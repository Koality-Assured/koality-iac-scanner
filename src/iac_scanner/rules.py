"""Pure declarative evaluators for versioned Terraform rule packs.

No ``eval``, ``exec``, or dynamic code loading is permitted anywhere in this module.
Every rule check is validated against a closed set of check kinds.
"""

from __future__ import annotations

import ipaddress
import re
import textwrap
from typing import Any, Callable

from iac_scanner.models import (
    VALID_SEVERITIES,
    DeclarativeRule,
    Resource,
    RuleStatus,
)
from iac_scanner.parsers.errors import ParseError
from iac_scanner.parsers.json_safe import parse_strict_json

RULE_ID_RE = re.compile(r"\AKIAC-[A-Z0-9]+-[0-9]{3,}\Z")
_HEREDOC_RE = re.compile(
    r"\A<<(-)?[ \t]*([A-Za-z_][A-Za-z0-9_-]*)[ \t]*\r?\n(.*?)\r?\n[ \t]*\2[ \t]*\Z",
    re.DOTALL,
)
_EXPRESSION_RE = re.compile(r"(?<!\$)(?:\$\$)*\$\{")
_INT_RE = re.compile(r"\A-?[0-9]+\Z")
_S3_BUCKET_ARN_RE = re.compile(r"\Aarn:aws(?:-[a-z0-9-]+)?:s3:::[^/*]+\Z")
_S3_ALL_BUCKETS_RE = re.compile(r"\A(?:\*|arn:aws(?:-[a-z0-9-]+)?:s3:::\*)\Z")
_IMAGE_DIGEST_RE = re.compile(r"\A[A-Za-z0-9._:/-]+@sha256:[0-9a-fA-F]{64}\Z")
_K8S_QTY_RE = re.compile(
    r"\A(-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)(?:[a-zA-Z]+)?\Z"
)
_CFN_INTRINSIC_KEYS = frozenset(
    {
        "Ref",
        "Condition",
        "Fn::Base64",
        "Fn::Cidr",
        "Fn::FindInMap",
        "Fn::GetAtt",
        "Fn::GetAZs",
        "Fn::ImportValue",
        "Fn::Join",
        "Fn::Select",
        "Fn::Split",
        "Fn::Sub",
        "Fn::Transform",
        "Fn::And",
        "Fn::Equals",
        "Fn::If",
        "Fn::Not",
        "Fn::Or",
    }
)
_MISSING = object()


class RuleSchemaError(ValueError):
    """Raised when a declarative rule definition in rules.json is invalid."""


def _is_cfn_intrinsic(value: Any) -> bool:
    """Return True if ``value`` is a CloudFormation intrinsic function dict."""
    if not isinstance(value, dict) or len(value) != 1:
        return False
    (key,) = value.keys()
    return isinstance(key, str) and key in _CFN_INTRINSIC_KEYS


def _is_hcl_expression(value: Any) -> bool:
    """Return True if ``value`` is an unresolved HCL interpolation or CFN intrinsic."""
    if isinstance(value, str):
        return bool(_EXPRESSION_RE.search(value))
    return _is_cfn_intrinsic(value)


def _combine_statuses(statuses: list[RuleStatus]) -> RuleStatus:
    """Combine multiple sub-check outcomes with precedence ``fail > unknown > pass``."""
    if not statuses:
        return "unknown"
    if "fail" in statuses:
        return "fail"
    if "unknown" in statuses:
        return "unknown"
    return "pass"


def _walk_values(current: Any, path: tuple[str, ...]) -> list[Any]:
    """Walk ``path`` through nested dicts and Terraform block lists.

    Returns a list of resolved leaf values, using ``_MISSING`` whenever a branch
    lacks the requested key or encounters an unresolved HCL expression.
    """
    if not path:
        return [current]

    key = path[0]
    rest = path[1:]

    if current is _MISSING or current is None or _is_hcl_expression(current):
        return [_MISSING]

    if isinstance(current, list):
        if not current:
            return [_MISSING]
        results: list[Any] = []
        for item in current:
            results.extend(_walk_values(item, path))
        return results

    if isinstance(current, dict):
        if key not in current:
            return [_MISSING]
        return _walk_values(current[key], rest)

    return [_MISSING]


def _coerce_bool(value: Any) -> bool | None:
    """Strictly interpret boolean literals (native bool or ``"true"``/``"false"``)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
    return None


def _coerce_int(value: Any) -> int | None:
    """Strictly interpret integer port/threshold literals without treating bools as ints."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if _INT_RE.fullmatch(stripped):
            try:
                return int(stripped)
            except ValueError:
                return None
    return None


def _is_wildcard_cidr(cidr: str) -> bool:
    """Return True if ``cidr`` represents all IPv4 (0.0.0.0/0) or IPv6 (::/0)."""
    try:
        network = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError:
        return False
    return network.prefixlen == 0


def _unwrap_heredoc(raw: str) -> str:
    """Unwrap an HCL heredoc literal (``<<EOF`` / ``<<-EOF``) if present."""
    match = _HEREDOC_RE.match(raw.strip())
    if not match:
        return raw
    indented, _tag, body = match.groups()
    if indented:
        return textwrap.dedent(body)
    return body


def _make_attr_equals(params: dict[str, Any]) -> Callable[[Resource], RuleStatus]:
    path_raw = params.get("path")
    if (
        not isinstance(path_raw, list)
        or not path_raw
        or not all(isinstance(p, str) and p for p in path_raw)
    ):
        raise RuleSchemaError("attr_equals requires non-empty string list 'path'")
    if "expected" not in params:
        raise RuleSchemaError("attr_equals requires 'expected'")
    expected = params["expected"]
    if not isinstance(expected, (bool, str, int)):
        raise RuleSchemaError("attr_equals 'expected' must be bool, str, or int")
    case_sensitive = params.get("case_sensitive", True)
    if not isinstance(case_sensitive, bool):
        raise RuleSchemaError("attr_equals 'case_sensitive' must be bool")
    path = tuple(path_raw)

    def _eval(resource: Resource) -> RuleStatus:
        leaves = _walk_values(resource.attributes, path)
        statuses: list[RuleStatus] = []
        for leaf in leaves:
            if leaf is _MISSING or leaf is None or _is_hcl_expression(leaf):
                statuses.append("unknown")
                continue
            if isinstance(expected, bool):
                coerced = _coerce_bool(leaf)
                if coerced is None:
                    statuses.append("unknown")
                else:
                    statuses.append("pass" if coerced is expected else "fail")
            elif isinstance(expected, int):
                coerced_int = _coerce_int(leaf)
                if coerced_int is None:
                    statuses.append("unknown")
                else:
                    statuses.append("pass" if coerced_int == expected else "fail")
            else:
                if not isinstance(leaf, str):
                    statuses.append("unknown")
                    continue
                left = leaf if case_sensitive else leaf.lower()
                right = expected if case_sensitive else expected.lower()
                statuses.append("pass" if left == right else "fail")
        return _combine_statuses(statuses)

    return _eval


def _make_all_attrs_true(params: dict[str, Any]) -> Callable[[Resource], RuleStatus]:
    attrs_raw = params.get("attrs")
    if (
        not isinstance(attrs_raw, list)
        or not attrs_raw
        or not all(isinstance(a, str) and a for a in attrs_raw)
    ):
        raise RuleSchemaError("all_attrs_true requires non-empty string list 'attrs'")
    path_raw = params.get("path", [])
    if not isinstance(path_raw, list) or not all(
        isinstance(p, str) and p for p in path_raw
    ):
        raise RuleSchemaError(
            "all_attrs_true optional 'path' must be a list of strings"
        )
    attrs = tuple(attrs_raw)
    base_path = tuple(path_raw)

    def _eval(resource: Resource) -> RuleStatus:
        targets = (
            _walk_values(resource.attributes, base_path)
            if base_path
            else [resource.attributes]
        )
        overall: list[RuleStatus] = []
        for target in targets:
            if (
                target is _MISSING
                or target is None
                or _is_hcl_expression(target)
                or not isinstance(target, dict)
            ):
                overall.append("unknown")
                continue
            statuses: list[RuleStatus] = []
            for attr in attrs:
                if attr not in target:
                    statuses.append("unknown")
                    continue
                raw_val = target[attr]
                if raw_val is None or _is_hcl_expression(raw_val):
                    statuses.append("unknown")
                    continue
                coerced = _coerce_bool(raw_val)
                if coerced is None:
                    statuses.append("unknown")
                elif coerced:
                    statuses.append("pass")
                else:
                    statuses.append("fail")
            overall.append(_combine_statuses(statuses))
        return _combine_statuses(overall)

    return _eval


def _make_attr_in(params: dict[str, Any]) -> Callable[[Resource], RuleStatus]:
    path_raw = params.get("path")
    allowed_raw = params.get("allowed")
    if (
        not isinstance(path_raw, list)
        or not path_raw
        or not all(isinstance(p, str) and p for p in path_raw)
    ):
        raise RuleSchemaError("attr_in requires non-empty string list 'path'")
    if (
        not isinstance(allowed_raw, list)
        or not allowed_raw
        or not all(isinstance(v, str) for v in allowed_raw)
    ):
        raise RuleSchemaError("attr_in requires non-empty string list 'allowed'")
    case_sensitive = params.get("case_sensitive", True)
    if not isinstance(case_sensitive, bool):
        raise RuleSchemaError("attr_in 'case_sensitive' must be bool")
    path = tuple(path_raw)
    allowed = {v if case_sensitive else v.lower() for v in allowed_raw}

    def _eval(resource: Resource) -> RuleStatus:
        leaves = _walk_values(resource.attributes, path)
        statuses: list[RuleStatus] = []
        for leaf in leaves:
            if leaf is _MISSING or leaf is None or _is_hcl_expression(leaf):
                statuses.append("unknown")
                continue
            if not isinstance(leaf, str):
                statuses.append("unknown")
                continue
            candidate = leaf if case_sensitive else leaf.lower()
            statuses.append("pass" if candidate in allowed else "fail")
        return _combine_statuses(statuses)

    return _eval


def _make_attr_not_in(params: dict[str, Any]) -> Callable[[Resource], RuleStatus]:
    path_raw = params.get("path")
    forbidden_raw = params.get("forbidden")
    if (
        not isinstance(path_raw, list)
        or not path_raw
        or not all(isinstance(p, str) and p for p in path_raw)
    ):
        raise RuleSchemaError("attr_not_in requires non-empty string list 'path'")
    if (
        not isinstance(forbidden_raw, list)
        or not forbidden_raw
        or not all(isinstance(v, str) for v in forbidden_raw)
    ):
        raise RuleSchemaError("attr_not_in requires non-empty string list 'forbidden'")
    case_sensitive = params.get("case_sensitive", True)
    if not isinstance(case_sensitive, bool):
        raise RuleSchemaError("attr_not_in 'case_sensitive' must be bool")
    path = tuple(path_raw)
    forbidden = {
        v.strip() if case_sensitive else v.strip().lower() for v in forbidden_raw
    }

    def _eval(resource: Resource) -> RuleStatus:
        leaves = _walk_values(resource.attributes, path)
        statuses: list[RuleStatus] = []
        for leaf in leaves:
            if leaf is _MISSING or leaf is None or _is_hcl_expression(leaf):
                statuses.append("unknown")
                continue
            if not isinstance(leaf, str):
                statuses.append("unknown")
                continue
            candidate = leaf.strip() if case_sensitive else leaf.strip().lower()
            statuses.append("fail" if candidate in forbidden else "pass")
        return _combine_statuses(statuses)

    return _eval


def _eval_cidr_list(raw_cidrs: Any) -> tuple[bool, bool]:
    """Return ``(has_open_cidr, has_unknown_cidr)`` for a CIDR list attribute."""
    if _is_hcl_expression(raw_cidrs):
        return False, True
    if not isinstance(raw_cidrs, list):
        return False, True
    has_open = False
    has_unknown = False
    for entry in raw_cidrs:
        if not isinstance(entry, str) or _is_hcl_expression(entry):
            has_unknown = True
            continue
        if _is_wildcard_cidr(entry):
            has_open = True
    return has_open, has_unknown


def _has_non_empty_sg_source(rule: dict[str, Any]) -> bool:
    """Return True if an SG rule specifies a non-empty non-CIDR peer source."""
    for list_key in ("security_groups", "prefix_list_ids"):
        val = rule.get(list_key)
        if isinstance(val, list) and len(val) > 0:
            return True
    src_sg = rule.get("source_security_group_id")
    if isinstance(src_sg, str) and src_sg.strip():
        return True
    return _coerce_bool(rule.get("self")) is True


def _eval_sg_ingress_rule(rule: Any, target_port: int) -> RuleStatus:
    """Evaluate a single security-group ingress rule dict against ``target_port``."""
    if not isinstance(rule, dict):
        return "unknown"

    raw_protocol = rule.get("protocol")
    if (
        raw_protocol is None
        or isinstance(raw_protocol, bool)
        or not isinstance(raw_protocol, (str, int))
        or _is_hcl_expression(raw_protocol)
    ):
        return "unknown"
    protocol = str(raw_protocol).strip().lower()

    is_all_protocols = protocol in ("-1", "all")
    is_tcp = protocol in ("tcp", "6")
    if not is_all_protocols and not is_tcp:
        return "pass"

    if is_tcp:
        from_port = _coerce_int(rule.get("from_port"))
        to_port = _coerce_int(rule.get("to_port"))
        if from_port is None or to_port is None:
            return "unknown"
        if from_port > to_port:
            return "unknown"
        if not (from_port <= target_port <= to_port):
            return "pass"

    has_cidr_attr = False
    has_open = False
    has_unknown = False
    for attr_name in ("cidr_blocks", "ipv6_cidr_blocks"):
        if attr_name in rule and rule[attr_name] is not None:
            has_cidr_attr = True
            attr_open, attr_unknown = _eval_cidr_list(rule[attr_name])
            has_open = has_open or attr_open
            has_unknown = has_unknown or attr_unknown

    if has_open:
        return "fail"
    if has_unknown:
        return "unknown"
    if has_cidr_attr:
        return "pass"

    if _has_non_empty_sg_source(rule):
        return "pass"

    return "unknown"


def _make_sg_no_open_ingress_port(
    params: dict[str, Any],
) -> Callable[[Resource], RuleStatus]:
    port = params.get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise RuleSchemaError(
            "sg_no_open_ingress_port requires integer 'port' in 1..65535"
        )

    def _eval(resource: Resource) -> RuleStatus:
        if resource.resource_type == "aws_security_group_rule":
            rule_type = resource.attributes.get("type")
            if rule_type is None or _is_hcl_expression(rule_type):
                return "unknown"
            if not isinstance(rule_type, str):
                return "unknown"
            lowered_type = rule_type.strip().lower()
            if lowered_type == "egress":
                return "pass"
            if lowered_type != "ingress":
                return "unknown"
            return _eval_sg_ingress_rule(resource.attributes, port)

        ingress = resource.attributes.get("ingress")
        if ingress is None or _is_hcl_expression(ingress):
            return "unknown"
        if isinstance(ingress, dict):
            return _eval_sg_ingress_rule(ingress, port)
        if not isinstance(ingress, list):
            return "unknown"
        if not ingress:
            return "pass"
        return _combine_statuses(
            [_eval_sg_ingress_rule(item, port) for item in ingress]
        )

    return _eval


def _make_attr_threshold(
    params: dict[str, Any], *, op: str
) -> Callable[[Resource], RuleStatus]:
    path_raw = params.get("path")
    if (
        not isinstance(path_raw, list)
        or not path_raw
        or not all(isinstance(p, str) and p for p in path_raw)
    ):
        raise RuleSchemaError(f"attr_{op} requires non-empty string list 'path'")
    key = "min_value" if op == "gte" else "max_value"
    threshold = params.get(key)
    if isinstance(threshold, bool) or not isinstance(threshold, int):
        raise RuleSchemaError(f"attr_{op} requires integer {key!r}")
    lower_bound: int | None = None
    if op == "lte" and "min_value" in params:
        raw_min = params["min_value"]
        if isinstance(raw_min, bool) or not isinstance(raw_min, int):
            raise RuleSchemaError("attr_lte optional 'min_value' must be an integer")
        if raw_min > threshold:
            raise RuleSchemaError("attr_lte 'min_value' must be <= 'max_value'")
        lower_bound = raw_min
    path = tuple(path_raw)

    def _eval(resource: Resource) -> RuleStatus:
        leaves = _walk_values(resource.attributes, path)
        statuses: list[RuleStatus] = []
        for leaf in leaves:
            if leaf is _MISSING or leaf is None or _is_hcl_expression(leaf):
                statuses.append("unknown")
                continue
            coerced = _coerce_int(leaf)
            if coerced is None:
                statuses.append("unknown")
                continue
            if op == "gte":
                statuses.append("pass" if coerced >= threshold else "fail")
            else:
                in_range = coerced <= threshold and (
                    lower_bound is None or coerced >= lower_bound
                )
                statuses.append("pass" if in_range else "fail")
        return _combine_statuses(statuses)

    return _eval


def _make_attr_gte(params: dict[str, Any]) -> Callable[[Resource], RuleStatus]:
    return _make_attr_threshold(params, op="gte")


def _make_attr_lte(params: dict[str, Any]) -> Callable[[Resource], RuleStatus]:
    return _make_attr_threshold(params, op="lte")


def _make_attr_non_empty(params: dict[str, Any]) -> Callable[[Resource], RuleStatus]:
    path_raw = params.get("path")
    if (
        not isinstance(path_raw, list)
        or not path_raw
        or not all(isinstance(p, str) and p for p in path_raw)
    ):
        raise RuleSchemaError("attr_non_empty requires non-empty string list 'path'")
    path = tuple(path_raw)

    def _eval(resource: Resource) -> RuleStatus:
        leaves = _walk_values(resource.attributes, path)
        statuses: list[RuleStatus] = []
        for leaf in leaves:
            if leaf is _MISSING or leaf is None or _is_hcl_expression(leaf):
                statuses.append("unknown")
            elif isinstance(leaf, str):
                statuses.append("pass" if leaf.strip() else "fail")
            elif isinstance(leaf, (list, dict)):
                statuses.append("pass" if len(leaf) > 0 else "fail")
            else:
                statuses.append("unknown")
        return _combine_statuses(statuses)

    return _eval


def _make_blocks_empty(params: dict[str, Any]) -> Callable[[Resource], RuleStatus]:
    attrs_raw = params.get("attrs")
    if (
        not isinstance(attrs_raw, list)
        or not attrs_raw
        or not all(isinstance(a, str) and a for a in attrs_raw)
    ):
        raise RuleSchemaError("blocks_empty requires non-empty string list 'attrs'")
    attrs = tuple(attrs_raw)

    def _eval(resource: Resource) -> RuleStatus:
        statuses: list[RuleStatus] = []
        for attr in attrs:
            if attr not in resource.attributes:
                statuses.append("unknown")
                continue
            raw_val = resource.attributes[attr]
            if raw_val is None or _is_hcl_expression(raw_val):
                statuses.append("unknown")
            elif isinstance(raw_val, (list, dict)):
                statuses.append("pass" if len(raw_val) == 0 else "fail")
            else:
                statuses.append("unknown")
        return _combine_statuses(statuses)

    return _eval


def _parse_iam_statements(
    resource: Resource, policy_attr: str
) -> list[dict[str, Any]] | None:
    """Parse an IAM policy JSON attribute strictly with heredoc and ``$$`` handling.

    Returns a list of statement dicts on valid structure, or ``None`` when the
    policy is missing, an unresolved HCL expression, invalid JSON, or has
    duplicate keys.
    """
    raw_policy = resource.attributes.get(policy_attr)
    if raw_policy is None or _is_hcl_expression(raw_policy):
        return None
    if not isinstance(raw_policy, str):
        return None

    unwrapped = _unwrap_heredoc(raw_policy).replace("$$", "$")
    try:
        doc = parse_strict_json(unwrapped, "inline-iam-policy")
    except (ParseError, ValueError, RecursionError):
        return None

    if not isinstance(doc, dict) or "Statement" not in doc:
        return None

    raw_statements = doc["Statement"]
    if isinstance(raw_statements, dict):
        return [raw_statements]
    if isinstance(raw_statements, list):
        return raw_statements
    return None


def _principal_has_wildcard(principal: Any) -> tuple[bool, bool]:
    """Return ``(has_wildcard, has_unknown)`` for an IAM statement Principal field."""
    if isinstance(principal, str):
        return principal.strip() == "*", False
    if isinstance(principal, dict):
        if not principal:
            return False, True
        has_wildcard = False
        has_unknown = False
        for value in principal.values():
            if isinstance(value, str):
                if value.strip() == "*":
                    has_wildcard = True
            elif isinstance(value, list):
                if not value:
                    has_unknown = True
                    continue
                for item in value:
                    if not isinstance(item, str):
                        has_unknown = True
                    elif item.strip() == "*":
                        has_wildcard = True
            else:
                has_unknown = True
        return has_wildcard, has_unknown
    return False, True


def _eval_sg_open_all_rule(rule: Any) -> RuleStatus:
    """Evaluate whether a single SG ingress rule allows all traffic from 0.0.0.0/0 or ::/0."""
    if not isinstance(rule, dict):
        return "unknown"

    raw_protocol = rule.get("protocol")
    if (
        raw_protocol is None
        or isinstance(raw_protocol, bool)
        or not isinstance(raw_protocol, (str, int))
        or _is_hcl_expression(raw_protocol)
    ):
        return "unknown"
    protocol = str(raw_protocol).strip().lower()

    is_all_protocols = protocol in ("-1", "all")
    if not is_all_protocols:
        if protocol not in ("tcp", "6", "udp", "17"):
            return "pass"
        from_port = _coerce_int(rule.get("from_port"))
        to_port = _coerce_int(rule.get("to_port"))
        if from_port is None or to_port is None or from_port > to_port:
            return "unknown"
        if not (from_port <= 1 and to_port >= 65535):
            return "pass"

    has_cidr_attr = False
    has_open = False
    has_unknown = False
    for attr_name in ("cidr_blocks", "ipv6_cidr_blocks"):
        if attr_name in rule and rule[attr_name] is not None:
            has_cidr_attr = True
            attr_open, attr_unknown = _eval_cidr_list(rule[attr_name])
            has_open = has_open or attr_open
            has_unknown = has_unknown or attr_unknown

    if has_open:
        return "fail"
    if has_unknown:
        return "unknown"
    if has_cidr_attr:
        return "pass"

    if _has_non_empty_sg_source(rule):
        return "pass"

    return "unknown"


def _make_sg_no_open_all_ingress(
    params: dict[str, Any],
) -> Callable[[Resource], RuleStatus]:
    if params:
        raise RuleSchemaError("sg_no_open_all_ingress takes no parameters")

    def _eval(resource: Resource) -> RuleStatus:
        if resource.resource_type == "aws_security_group_rule":
            rule_type = resource.attributes.get("type")
            if (
                rule_type is None
                or _is_hcl_expression(rule_type)
                or not isinstance(rule_type, str)
            ):
                return "unknown"
            lowered_type = rule_type.strip().lower()
            if lowered_type == "egress":
                return "pass"
            if lowered_type != "ingress":
                return "unknown"
            return _eval_sg_open_all_rule(resource.attributes)

        ingress = resource.attributes.get("ingress")
        if ingress is None or _is_hcl_expression(ingress):
            return "unknown"
        if isinstance(ingress, dict):
            return _eval_sg_open_all_rule(ingress)
        if not isinstance(ingress, list):
            return "unknown"
        if not ingress:
            return "pass"
        return _combine_statuses([_eval_sg_open_all_rule(item) for item in ingress])

    return _eval


def _eval_nacl_ingress_rule(
    rule: Any, target_port: int, *, action_key: str
) -> RuleStatus:
    """Evaluate a single NACL ingress rule against ``target_port``."""
    if not isinstance(rule, dict):
        return "unknown"

    raw_action = rule.get(action_key)
    if (
        raw_action is None
        or _is_hcl_expression(raw_action)
        or not isinstance(raw_action, str)
    ):
        return "unknown"
    action = raw_action.strip().lower()
    if action == "deny":
        return "pass"
    if action != "allow":
        return "unknown"

    raw_protocol = rule.get("protocol")
    if (
        raw_protocol is None
        or isinstance(raw_protocol, bool)
        or not isinstance(raw_protocol, (str, int))
        or _is_hcl_expression(raw_protocol)
    ):
        return "unknown"
    protocol = str(raw_protocol).strip().lower()

    is_all_protocols = protocol in ("-1", "all")
    is_tcp = protocol in ("tcp", "6")
    if not is_all_protocols and not is_tcp:
        return "pass"

    if is_tcp:
        from_port = _coerce_int(rule.get("from_port"))
        to_port = _coerce_int(rule.get("to_port"))
        if from_port is None or to_port is None or from_port > to_port:
            return "unknown"
        if not (from_port <= target_port <= to_port):
            return "pass"

    has_cidr_attr = False
    has_open = False
    has_unknown = False
    for attr_name in ("cidr_block", "ipv6_cidr_block"):
        raw_cidr = rule.get(attr_name)
        if raw_cidr is None:
            continue
        if (
            not isinstance(raw_cidr, str)
            or not raw_cidr.strip()
            or _is_hcl_expression(raw_cidr)
        ):
            has_unknown = True
            continue
        has_cidr_attr = True
        if _is_wildcard_cidr(raw_cidr):
            has_open = True

    if has_open:
        return "fail"
    if has_unknown:
        return "unknown"
    if has_cidr_attr:
        return "pass"
    return "unknown"


def _make_nacl_no_open_ingress_port(
    params: dict[str, Any],
) -> Callable[[Resource], RuleStatus]:
    port = params.get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise RuleSchemaError(
            "nacl_no_open_ingress_port requires integer 'port' in 1..65535"
        )

    def _eval(resource: Resource) -> RuleStatus:
        if resource.resource_type == "aws_network_acl_rule":
            egress_raw = resource.attributes.get("egress")
            if egress_raw is None or _is_hcl_expression(egress_raw):
                return "unknown"
            egress = _coerce_bool(egress_raw)
            if egress is None:
                return "unknown"
            if egress:
                return "pass"
            return _eval_nacl_ingress_rule(
                resource.attributes, port, action_key="rule_action"
            )

        ingress = resource.attributes.get("ingress")
        if ingress is None or _is_hcl_expression(ingress):
            return "unknown"
        if isinstance(ingress, dict):
            return _eval_nacl_ingress_rule(ingress, port, action_key="action")
        if not isinstance(ingress, list):
            return "unknown"
        if not ingress:
            return "pass"
        return _combine_statuses(
            [
                _eval_nacl_ingress_rule(item, port, action_key="action")
                for item in ingress
            ]
        )

    return _eval


def _eval_iam_allow_statements(statements: list[Any]) -> RuleStatus:
    """Shared IAM wildcard-Action / NotAction evaluator for Terraform and CloudFormation."""
    if not statements:
        return "pass"

    statuses: list[RuleStatus] = []
    for stmt in statements:
        if not isinstance(stmt, dict):
            statuses.append("unknown")
            continue
        effect = stmt.get("Effect")
        if not isinstance(effect, str):
            statuses.append("unknown")
            continue
        if effect.strip().lower() != "allow":
            statuses.append("pass")
            continue
        if "NotAction" in stmt:
            statuses.append("fail")
            continue
        action = stmt.get("Action")
        if action is None or _is_hcl_expression(action):
            statuses.append("unknown")
            continue
        if isinstance(action, str):
            statuses.append("fail" if action.strip() in ("*", "*:*") else "pass")
            continue
        if not isinstance(action, list):
            statuses.append("unknown")
            continue
        action_statuses: list[RuleStatus] = []
        for item in action:
            if not isinstance(item, str) or _is_hcl_expression(item):
                action_statuses.append("unknown")
            elif item.strip() in ("*", "*:*"):
                action_statuses.append("fail")
            else:
                action_statuses.append("pass")
        statuses.append(_combine_statuses(action_statuses))
    return _combine_statuses(statuses)


def _make_iam_no_wildcard_allow(
    params: dict[str, Any],
) -> Callable[[Resource], RuleStatus]:
    policy_attr = params.get("policy_attr", "policy")
    if not isinstance(policy_attr, str) or not policy_attr:
        raise RuleSchemaError(
            "iam_no_wildcard_allow 'policy_attr' must be a non-empty string"
        )

    def _eval(resource: Resource) -> RuleStatus:
        statements = _parse_iam_statements(resource, policy_attr)
        if statements is None:
            return "unknown"
        return _eval_iam_allow_statements(statements)

    return _eval


def _make_iam_no_wildcard_resource(
    params: dict[str, Any],
) -> Callable[[Resource], RuleStatus]:
    policy_attr = params.get("policy_attr", "policy")
    if not isinstance(policy_attr, str) or not policy_attr:
        raise RuleSchemaError(
            "iam_no_wildcard_resource 'policy_attr' must be a non-empty string"
        )

    def _eval(resource: Resource) -> RuleStatus:
        statements = _parse_iam_statements(resource, policy_attr)
        if statements is None:
            return "unknown"
        if not statements:
            return "pass"

        statuses: list[RuleStatus] = []
        for stmt in statements:
            if not isinstance(stmt, dict):
                statuses.append("unknown")
                continue
            effect = stmt.get("Effect")
            if not isinstance(effect, str):
                statuses.append("unknown")
                continue
            if effect.strip().lower() != "allow":
                statuses.append("pass")
                continue
            if "NotResource" in stmt:
                statuses.append("fail")
                continue
            res_field = stmt.get("Resource")
            if res_field is None:
                statuses.append("unknown")
                continue
            if isinstance(res_field, str):
                statuses.append("fail" if res_field.strip() == "*" else "pass")
                continue
            if not isinstance(res_field, list):
                statuses.append("unknown")
                continue
            if not res_field:
                statuses.append("unknown")
                continue
            res_statuses: list[RuleStatus] = []
            for item in res_field:
                if not isinstance(item, str):
                    res_statuses.append("unknown")
                elif item.strip() == "*":
                    res_statuses.append("fail")
                else:
                    res_statuses.append("pass")
            statuses.append(_combine_statuses(res_statuses))
        return _combine_statuses(statuses)

    return _eval


def _has_effective_condition(condition: Any) -> bool:
    """Return True if an IAM Condition contains a non-empty operator and key/value."""
    if not isinstance(condition, dict) or not condition:
        return False
    for op, body in condition.items():
        if not isinstance(op, str) or not op.strip():
            continue
        if not isinstance(body, dict) or not body:
            continue
        for key, value in body.items():
            if not isinstance(key, str) or not key.strip():
                continue
            if isinstance(value, bool) or isinstance(value, int):
                return True
            if isinstance(value, str) and value.strip():
                return True
            if isinstance(value, list) and len(value) > 0:
                if any(
                    isinstance(item, (bool, int))
                    or (isinstance(item, str) and item.strip())
                    for item in value
                ):
                    return True
    return False


def _make_iam_no_wildcard_principal(
    params: dict[str, Any],
) -> Callable[[Resource], RuleStatus]:
    policy_attr = params.get("policy_attr", "assume_role_policy")
    if not isinstance(policy_attr, str) or not policy_attr:
        raise RuleSchemaError(
            "iam_no_wildcard_principal 'policy_attr' must be a non-empty string"
        )

    def _eval(resource: Resource) -> RuleStatus:
        statements = _parse_iam_statements(resource, policy_attr)
        if statements is None:
            return "unknown"
        if not statements:
            return "pass"

        statuses: list[RuleStatus] = []
        for stmt in statements:
            if not isinstance(stmt, dict):
                statuses.append("unknown")
                continue
            effect = stmt.get("Effect")
            if not isinstance(effect, str):
                statuses.append("unknown")
                continue
            if effect.strip().lower() != "allow":
                statuses.append("pass")
                continue
            if "Principal" not in stmt:
                statuses.append("unknown")
                continue
            has_wildcard, has_unknown = _principal_has_wildcard(stmt["Principal"])
            if has_wildcard:
                if _has_effective_condition(stmt.get("Condition")):
                    statuses.append("pass")
                else:
                    statuses.append("fail")
            elif has_unknown:
                statuses.append("unknown")
            else:
                statuses.append("pass")
        return _combine_statuses(statuses)

    return _eval


def _principal_is_aws_wildcard(principal: Any) -> bool:
    """Return True only for ``\"*\"`` or ``{\"AWS\": \"*\" | [..., \"*\"]}`` with all valid strings."""
    if isinstance(principal, str):
        return principal.strip() == "*"
    if isinstance(principal, dict) and len(principal) == 1:
        ((key, value),) = principal.items()
        if not isinstance(key, str) or key.strip() != "AWS":
            return False
        if isinstance(value, str):
            return value.strip() == "*"
        if isinstance(value, list) and len(value) > 0:
            return all(
                isinstance(item, str) and item.strip() for item in value
            ) and any(item.strip() == "*" for item in value)
    return False


def _action_covers_s3_all(action: Any) -> bool:
    if isinstance(action, str):
        return action.strip().lower() in ("*", "s3:*")
    if isinstance(action, list) and len(action) > 0:
        return all(isinstance(item, str) and item.strip() for item in action) and any(
            item.strip().lower() in ("*", "s3:*") for item in action
        )
    return False


def _resource_covers_bucket_and_objects(res_field: Any) -> bool:
    """Return True only if every Resource entry is a non-empty string covering both bucket and objects."""
    if isinstance(res_field, str):
        entries = [res_field.strip()] if res_field.strip() else []
    elif isinstance(res_field, list) and len(res_field) > 0:
        if not all(isinstance(item, str) and item.strip() for item in res_field):
            return False
        entries = [item.strip() for item in res_field]
    else:
        return False

    if not entries:
        return False
    entry_set = set(entries)
    if any(_S3_ALL_BUCKETS_RE.fullmatch(entry) for entry in entry_set):
        return True
    for entry in entry_set:
        if _S3_BUCKET_ARN_RE.fullmatch(entry) and f"{entry}/*" in entry_set:
            return True
    return False


def _condition_only_denies_secure_transport(condition: Any) -> bool:
    """Return True only if Condition is exactly ``{\"Bool\": {\"aws:SecureTransport\": false}}``."""
    if not isinstance(condition, dict) or len(condition) != 1:
        return False
    ((cond_op, cond_body),) = condition.items()
    if not isinstance(cond_op, str) or cond_op.strip().lower() != "bool":
        return False
    if not isinstance(cond_body, dict) or len(cond_body) != 1:
        return False
    ((key, value),) = cond_body.items()
    if not isinstance(key, str) or key.strip().lower() != "aws:securetransport":
        return False
    return _coerce_bool(value) is False


def _contains_dynamic_expression(value: Any) -> bool:
    """Return True if ``value`` or any nested item inside a list/dict is a dynamic expression."""
    stack: list[Any] = [value]
    while stack:
        current = stack.pop()
        if _is_hcl_expression(current):
            return True
        if isinstance(current, list):
            stack.extend(current)
        elif isinstance(current, dict):
            stack.extend(current.values())
    return False


def _eval_s3_tls_deny_statements(statements: list[Any]) -> RuleStatus:
    """Shared S3 insecure-transport deny evaluator for Terraform and CloudFormation."""
    saw_unknown = False
    for stmt in statements:
        if not isinstance(stmt, dict):
            saw_unknown = True
            continue
        effect = stmt.get("Effect")
        if not isinstance(effect, str):
            saw_unknown = True
            continue
        if effect.strip().lower() != "deny":
            continue
        if any(k in stmt for k in ("NotAction", "NotResource", "NotPrincipal")):
            continue
        if (
            _contains_dynamic_expression(stmt.get("Principal"))
            or _contains_dynamic_expression(stmt.get("Action"))
            or _contains_dynamic_expression(stmt.get("Resource"))
            or _contains_dynamic_expression(stmt.get("Condition"))
        ):
            saw_unknown = True
            continue
        if not _principal_is_aws_wildcard(stmt.get("Principal")):
            continue
        if not _action_covers_s3_all(stmt.get("Action")):
            continue
        if not _resource_covers_bucket_and_objects(stmt.get("Resource")):
            continue
        if _condition_only_denies_secure_transport(stmt.get("Condition")):
            return "pass"

    return "unknown" if saw_unknown else "fail"


def _make_s3_policy_denies_insecure_transport(
    params: dict[str, Any],
) -> Callable[[Resource], RuleStatus]:
    policy_attr = params.get("policy_attr", "policy")
    if not isinstance(policy_attr, str) or not policy_attr:
        raise RuleSchemaError(
            "s3_policy_denies_insecure_transport 'policy_attr' must be a non-empty string"
        )

    def _eval(resource: Resource) -> RuleStatus:
        statements = _parse_iam_statements(resource, policy_attr)
        if statements is None:
            return "unknown"
        return _eval_s3_tls_deny_statements(statements)

    return _eval


def _extract_cfn_policy_statements(raw_doc: Any) -> list[Any] | None:
    """Extract Statement list from a CFN PolicyDocument dict or JSON string."""
    if raw_doc is None or _is_hcl_expression(raw_doc):
        return None
    if isinstance(raw_doc, str):
        try:
            doc = parse_strict_json(raw_doc, "cfn-policy-document")
        except (ParseError, ValueError, RecursionError):
            return None
    elif isinstance(raw_doc, dict):
        doc = raw_doc
    else:
        return None
    if not isinstance(doc, dict) or "Statement" not in doc:
        return None
    raw_statements = doc["Statement"]
    if _is_hcl_expression(raw_statements):
        return None
    if isinstance(raw_statements, dict):
        return [raw_statements]
    if isinstance(raw_statements, list):
        return raw_statements
    return None


def _eval_cfn_sg_ingress_rule(rule: Any, target_port: int) -> RuleStatus:
    """Evaluate a single CloudFormation EC2 SecurityGroup ingress rule against ``target_port``."""
    if not isinstance(rule, dict) or _is_hcl_expression(rule):
        return "unknown"

    raw_protocol = rule.get("IpProtocol")
    if (
        raw_protocol is None
        or isinstance(raw_protocol, bool)
        or not isinstance(raw_protocol, (str, int))
        or _is_hcl_expression(raw_protocol)
    ):
        return "unknown"
    protocol = str(raw_protocol).strip().lower()

    is_all_protocols = protocol in ("-1", "all")
    is_tcp = protocol in ("tcp", "6")
    if not is_all_protocols and not is_tcp:
        return "pass"

    if is_tcp:
        from_port = _coerce_int(rule.get("FromPort"))
        to_port = _coerce_int(rule.get("ToPort"))
        if from_port is None or to_port is None or from_port > to_port:
            return "unknown"
        if not (from_port <= target_port <= to_port):
            return "pass"

    has_cidr = False
    has_open = False
    has_unknown = False
    for cidr_key in ("CidrIp", "CidrIpv6"):
        if cidr_key in rule and rule[cidr_key] is not None:
            has_cidr = True
            val = rule[cidr_key]
            if not isinstance(val, str) or _is_hcl_expression(val):
                has_unknown = True
            elif _is_wildcard_cidr(val):
                has_open = True

    if has_open:
        return "fail"
    if has_unknown:
        return "unknown"
    if has_cidr:
        return "pass"

    for peer_key in (
        "SourceSecurityGroupId",
        "SourceSecurityGroupName",
        "SourcePrefixListId",
    ):
        if peer_key in rule and rule[peer_key] is not None:
            peer_val = rule[peer_key]
            if _is_hcl_expression(peer_val):
                return "unknown"
            if isinstance(peer_val, str) and peer_val.strip():
                return "pass"
    return "unknown"


def _make_cfn_sg_no_open_ingress_port(
    params: dict[str, Any],
) -> Callable[[Resource], RuleStatus]:
    port = params.get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise RuleSchemaError(
            "cfn_sg_no_open_ingress_port requires integer 'port' in 1..65535"
        )

    def _eval(resource: Resource) -> RuleStatus:
        props = resource.attributes.get("Properties")
        if props is None or _is_hcl_expression(props) or not isinstance(props, dict):
            return "unknown"
        if resource.resource_type == "AWS::EC2::SecurityGroupIngress":
            return _eval_cfn_sg_ingress_rule(props, port)
        ingress = props.get("SecurityGroupIngress")
        if ingress is None or _is_hcl_expression(ingress):
            return "unknown"
        if isinstance(ingress, dict):
            return _eval_cfn_sg_ingress_rule(ingress, port)
        if not isinstance(ingress, list):
            return "unknown"
        if not ingress:
            return "pass"
        return _combine_statuses(
            [_eval_cfn_sg_ingress_rule(item, port) for item in ingress]
        )

    return _eval


def _make_cfn_iam_no_wildcard_allow(
    params: dict[str, Any],
) -> Callable[[Resource], RuleStatus]:
    if params:
        raise RuleSchemaError("cfn_iam_no_wildcard_allow takes no parameters")

    def _eval(resource: Resource) -> RuleStatus:
        props = resource.attributes.get("Properties")
        if props is None or _is_hcl_expression(props) or not isinstance(props, dict):
            return "unknown"
        has_doc = "PolicyDocument" in props
        has_policies = "Policies" in props
        if not has_doc and not has_policies:
            return "unknown"
        statuses: list[RuleStatus] = []
        if has_doc:
            statements = _extract_cfn_policy_statements(props.get("PolicyDocument"))
            if statements is None:
                statuses.append("unknown")
            else:
                statuses.append(_eval_iam_allow_statements(statements))
        if has_policies:
            policies = props.get("Policies")
            if policies is None or _is_hcl_expression(policies):
                statuses.append("unknown")
            elif not isinstance(policies, list):
                statuses.append("unknown")
            elif not policies:
                statuses.append("pass")
            else:
                for entry in policies:
                    if not isinstance(entry, dict) or _is_hcl_expression(entry):
                        statuses.append("unknown")
                        continue
                    statements = _extract_cfn_policy_statements(
                        entry.get("PolicyDocument")
                    )
                    if statements is None:
                        statuses.append("unknown")
                    else:
                        statuses.append(_eval_iam_allow_statements(statements))
        return _combine_statuses(statuses)

    return _eval


def _make_cfn_s3_policy_denies_insecure_transport(
    params: dict[str, Any],
) -> Callable[[Resource], RuleStatus]:
    if params:
        raise RuleSchemaError(
            "cfn_s3_policy_denies_insecure_transport takes no parameters"
        )

    def _eval(resource: Resource) -> RuleStatus:
        props = resource.attributes.get("Properties")
        if props is None or _is_hcl_expression(props) or not isinstance(props, dict):
            return "unknown"
        statements = _extract_cfn_policy_statements(props.get("PolicyDocument"))
        if statements is None:
            return "unknown"
        return _eval_s3_tls_deny_statements(statements)

    return _eval


def _k8s_pod_spec(resource: Resource) -> dict[str, Any] | None:
    """Extract PodSpec dict across K8s workload kinds."""
    spec = resource.attributes.get("spec")
    if not isinstance(spec, dict):
        return None
    if resource.resource_type == "Pod":
        return spec
    if resource.resource_type == "CronJob":
        job_tmpl = spec.get("jobTemplate")
        if not isinstance(job_tmpl, dict):
            return None
        job_spec = job_tmpl.get("spec")
        if not isinstance(job_spec, dict):
            return None
        tmpl = job_spec.get("template")
        if not isinstance(tmpl, dict):
            return None
        pod_spec = tmpl.get("spec")
        return pod_spec if isinstance(pod_spec, dict) else None
    tmpl = spec.get("template")
    if not isinstance(tmpl, dict):
        return None
    pod_spec = tmpl.get("spec")
    return pod_spec if isinstance(pod_spec, dict) else None


def _k8s_containers(pod_spec: dict[str, Any]) -> list[dict[str, Any]] | None:
    """Collect containers, initContainers, and ephemeralContainers from a PodSpec."""
    collected: list[dict[str, Any]] = []
    for key in ("containers", "initContainers", "ephemeralContainers"):
        raw = pod_spec.get(key)
        if raw is None:
            if key == "containers":
                return None
            continue
        if not isinstance(raw, list):
            return None
        for item in raw:
            if not isinstance(item, dict):
                return None
            collected.append(item)
    return collected if collected else None


def _eval_expected_scalar(
    leaf: Any, expected: bool | str | int, case_sensitive: bool
) -> RuleStatus:
    if leaf is _MISSING or leaf is None or _is_hcl_expression(leaf):
        return "unknown"
    if isinstance(expected, bool):
        coerced = _coerce_bool(leaf)
        if coerced is None:
            return "unknown"
        return "pass" if coerced is expected else "fail"
    if isinstance(expected, int):
        coerced_int = _coerce_int(leaf)
        if coerced_int is None:
            return "unknown"
        return "pass" if coerced_int == expected else "fail"
    if not isinstance(leaf, str):
        return "unknown"
    left = leaf if case_sensitive else leaf.lower()
    right = expected if case_sensitive else expected.lower()
    return "pass" if left == right else "fail"


def _make_k8s_container_attr_equals(
    params: dict[str, Any],
) -> Callable[[Resource], RuleStatus]:
    path_raw = params.get("path")
    if (
        not isinstance(path_raw, list)
        or not path_raw
        or not all(isinstance(p, str) and p for p in path_raw)
    ):
        raise RuleSchemaError(
            "k8s_container_attr_equals requires non-empty string list 'path'"
        )
    if "expected" not in params or not isinstance(params["expected"], (bool, str, int)):
        raise RuleSchemaError(
            "k8s_container_attr_equals requires bool, str, or int 'expected'"
        )
    expected = params["expected"]
    case_sensitive = params.get("case_sensitive", True)
    if not isinstance(case_sensitive, bool):
        raise RuleSchemaError("k8s_container_attr_equals 'case_sensitive' must be bool")
    fallback_raw = params.get("pod_fallback_path")
    fallback_path: tuple[str, ...] | None = None
    if fallback_raw is not None:
        if (
            not isinstance(fallback_raw, list)
            or not fallback_raw
            or not all(isinstance(p, str) and p for p in fallback_raw)
        ):
            raise RuleSchemaError(
                "k8s_container_attr_equals optional 'pod_fallback_path' must be a non-empty string list"
            )
        fallback_path = tuple(fallback_raw)
    path = tuple(path_raw)

    def _eval(resource: Resource) -> RuleStatus:
        pod_spec = _k8s_pod_spec(resource)
        if pod_spec is None:
            return "unknown"
        containers = _k8s_containers(pod_spec)
        if containers is None:
            return "unknown"
        pod_fallback_val: Any = _MISSING
        if fallback_path is not None:
            fb_leaves = _walk_values(pod_spec, fallback_path)
            if len(fb_leaves) == 1:
                pod_fallback_val = fb_leaves[0]
        statuses: list[RuleStatus] = []
        for container in containers:
            leaves = _walk_values(container, path)
            if leaves == [_MISSING] and pod_fallback_val is not _MISSING:
                statuses.append(
                    _eval_expected_scalar(pod_fallback_val, expected, case_sensitive)
                )
            else:
                statuses.append(
                    _combine_statuses(
                        [
                            _eval_expected_scalar(leaf, expected, case_sensitive)
                            for leaf in leaves
                        ]
                    )
                )
        return _combine_statuses(statuses)

    return _eval


def _make_k8s_pod_attr_equals(
    params: dict[str, Any],
) -> Callable[[Resource], RuleStatus]:
    path_raw = params.get("path")
    if (
        not isinstance(path_raw, list)
        or not path_raw
        or not all(isinstance(p, str) and p for p in path_raw)
    ):
        raise RuleSchemaError(
            "k8s_pod_attr_equals requires non-empty string list 'path'"
        )
    if "expected" not in params or not isinstance(params["expected"], (bool, str, int)):
        raise RuleSchemaError(
            "k8s_pod_attr_equals requires bool, str, or int 'expected'"
        )
    expected = params["expected"]
    case_sensitive = params.get("case_sensitive", True)
    if not isinstance(case_sensitive, bool):
        raise RuleSchemaError("k8s_pod_attr_equals 'case_sensitive' must be bool")
    path = tuple(path_raw)

    def _eval(resource: Resource) -> RuleStatus:
        pod_spec = _k8s_pod_spec(resource)
        if pod_spec is None:
            return "unknown"
        leaves = _walk_values(pod_spec, path)
        return _combine_statuses(
            [_eval_expected_scalar(leaf, expected, case_sensitive) for leaf in leaves]
        )

    return _eval


def _make_k8s_container_resources_limits(
    params: dict[str, Any],
) -> Callable[[Resource], RuleStatus]:
    if params:
        raise RuleSchemaError("k8s_container_resources_limits takes no parameters")

    def _limit_present(val: Any) -> bool:
        if isinstance(val, str):
            stripped = val.strip()
            if not stripped:
                return False
            match = _K8S_QTY_RE.fullmatch(stripped)
            if match:
                try:
                    return float(match.group(1)) > 0
                except ValueError:
                    return False
            return False
        if isinstance(val, bool):
            return False
        if isinstance(val, (int, float)):
            return val > 0
        return False

    def _eval(resource: Resource) -> RuleStatus:
        pod_spec = _k8s_pod_spec(resource)
        if pod_spec is None:
            return "unknown"
        containers = _k8s_containers(pod_spec)
        if containers is None:
            return "unknown"
        statuses: list[RuleStatus] = []
        for container in containers:
            if "resources" not in container or container["resources"] is None:
                statuses.append("unknown")
                continue
            resources = container["resources"]
            if not isinstance(resources, dict):
                statuses.append("unknown")
                continue
            if "limits" not in resources or resources["limits"] is None:
                statuses.append("fail")
                continue
            limits = resources["limits"]
            if not isinstance(limits, dict):
                statuses.append("unknown")
                continue
            if _limit_present(limits.get("cpu")) and _limit_present(
                limits.get("memory")
            ):
                statuses.append("pass")
            else:
                statuses.append("fail")
        return _combine_statuses(statuses)

    return _eval


def _make_k8s_container_image_pinned(
    params: dict[str, Any],
) -> Callable[[Resource], RuleStatus]:
    if params:
        raise RuleSchemaError("k8s_container_image_pinned takes no parameters")

    def _eval_image(raw_image: Any) -> RuleStatus:
        if not isinstance(raw_image, str):
            return "unknown"
        image = raw_image.strip()
        if not image:
            return "unknown"
        if "@" in image:
            return "pass" if _IMAGE_DIGEST_RE.fullmatch(image) else "fail"
        last_segment = image.rsplit("/", 1)[-1]
        if ":" not in last_segment:
            return "fail"
        tag = last_segment.rsplit(":", 1)[1]
        if not tag or tag.lower() == "latest":
            return "fail"
        return "pass"

    def _eval(resource: Resource) -> RuleStatus:
        pod_spec = _k8s_pod_spec(resource)
        if pod_spec is None:
            return "unknown"
        containers = _k8s_containers(pod_spec)
        if containers is None:
            return "unknown"
        return _combine_statuses([_eval_image(c.get("image")) for c in containers])

    return _eval


def _make_k8s_container_drops_all_caps(
    params: dict[str, Any],
) -> Callable[[Resource], RuleStatus]:
    if params:
        raise RuleSchemaError("k8s_container_drops_all_caps takes no parameters")

    def _eval(resource: Resource) -> RuleStatus:
        pod_spec = _k8s_pod_spec(resource)
        if pod_spec is None:
            return "unknown"
        containers = _k8s_containers(pod_spec)
        if containers is None:
            return "unknown"
        statuses: list[RuleStatus] = []
        for container in containers:
            sec_ctx = container.get("securityContext")
            if not isinstance(sec_ctx, dict):
                statuses.append("unknown")
                continue
            caps = sec_ctx.get("capabilities")
            if not isinstance(caps, dict):
                statuses.append("unknown")
                continue
            drop = caps.get("drop")
            if not isinstance(drop, list):
                statuses.append("unknown")
                continue
            if not any(
                isinstance(item, str) and item.strip().upper() == "ALL" for item in drop
            ):
                statuses.append("fail")
                continue
            if "add" in caps and caps["add"] is not None:
                added = caps["add"]
                if not isinstance(added, list) or any(
                    not isinstance(item, str) for item in added
                ):
                    statuses.append("unknown")
                    continue
                if any(item.strip() for item in added):
                    statuses.append("fail")
                    continue
            statuses.append("pass")
        return _combine_statuses(statuses)

    return _eval


def _make_k8s_rbac_no_wildcard(
    params: dict[str, Any],
) -> Callable[[Resource], RuleStatus]:
    if params:
        raise RuleSchemaError("k8s_rbac_no_wildcard takes no parameters")

    def _eval(resource: Resource) -> RuleStatus:
        rules = resource.attributes.get("rules")
        if rules is None:
            return "unknown"
        if not isinstance(rules, list):
            return "unknown"
        if not rules:
            return "pass"
        statuses: list[RuleStatus] = []
        for rule in rules:
            if not isinstance(rule, dict):
                statuses.append("unknown")
                continue
            for field in ("verbs", "resources", "apiGroups"):
                raw = rule.get(field)
                if raw is None:
                    statuses.append("unknown")
                    continue
                if not isinstance(raw, list):
                    statuses.append("unknown")
                    continue
                if any(isinstance(v, str) and v.strip() == "*" for v in raw):
                    statuses.append("fail")
                elif any(not isinstance(v, str) for v in raw):
                    statuses.append("unknown")
                else:
                    statuses.append("pass")
            if "nonResourceURLs" in rule and rule["nonResourceURLs"] is not None:
                raw_urls = rule["nonResourceURLs"]
                if not isinstance(raw_urls, list):
                    statuses.append("unknown")
                elif any(
                    isinstance(v, str) and v.strip() in ("*", "/*") for v in raw_urls
                ):
                    statuses.append("fail")
                elif any(not isinstance(v, str) for v in raw_urls):
                    statuses.append("unknown")
                else:
                    statuses.append("pass")
        return _combine_statuses(statuses)

    return _eval


def _make_k8s_rbac_no_cluster_admin_binding(
    params: dict[str, Any],
) -> Callable[[Resource], RuleStatus]:
    if params:
        raise RuleSchemaError("k8s_rbac_no_cluster_admin_binding takes no parameters")

    def _eval(resource: Resource) -> RuleStatus:
        role_ref = resource.attributes.get("roleRef")
        if not isinstance(role_ref, dict):
            return "unknown"
        kind = role_ref.get("kind")
        name = role_ref.get("name")
        if not isinstance(kind, str) or not isinstance(name, str):
            return "unknown"
        if not kind.strip() or not name.strip():
            return "unknown"
        if kind.strip() == "ClusterRole" and name.strip() == "cluster-admin":
            return "fail"
        return "pass"

    return _eval


def _make_k8s_network_policy_restricts_ingress(
    params: dict[str, Any],
) -> Callable[[Resource], RuleStatus]:
    if params:
        raise RuleSchemaError(
            "k8s_network_policy_restricts_ingress takes no parameters"
        )

    def _eval_peer(peer: Any) -> RuleStatus:
        if not isinstance(peer, dict):
            return "unknown"
        if not peer:
            return "fail"
        checked = False
        statuses: list[RuleStatus] = []
        if "ipBlock" in peer:
            checked = True
            ip_block = peer["ipBlock"]
            if not isinstance(ip_block, dict):
                statuses.append("unknown")
            else:
                cidr = ip_block.get("cidr")
                if not isinstance(cidr, str) or not cidr.strip():
                    statuses.append("unknown")
                elif _is_wildcard_cidr(cidr):
                    statuses.append("fail")
                else:
                    statuses.append("pass")
        for sel_key in ("namespaceSelector", "podSelector"):
            if sel_key in peer:
                checked = True
                selector = peer[sel_key]
                if not isinstance(selector, dict):
                    statuses.append("unknown")
                elif not selector or (
                    not selector.get("matchLabels")
                    and not selector.get("matchExpressions")
                ):
                    statuses.append("fail")
                else:
                    statuses.append("pass")
        if not checked:
            return "fail"
        return _combine_statuses(statuses)

    def _eval(resource: Resource) -> RuleStatus:
        spec = resource.attributes.get("spec")
        if not isinstance(spec, dict):
            return "unknown"
        if "policyTypes" in spec and spec["policyTypes"] is not None:
            policy_types = spec["policyTypes"]
            if not isinstance(policy_types, list):
                return "unknown"
            if policy_types:
                if any(
                    not isinstance(pt, str) or pt not in ("Ingress", "Egress")
                    for pt in policy_types
                ):
                    return "unknown"
                if "Ingress" not in policy_types:
                    return "pass"
        if "ingress" not in spec:
            return "unknown"
        ingress = spec.get("ingress")
        if not isinstance(ingress, list):
            return "unknown"
        if not ingress:
            return "pass"
        statuses: list[RuleStatus] = []
        for rule in ingress:
            if not isinstance(rule, dict):
                statuses.append("unknown")
                continue
            if "from" not in rule or rule["from"] is None:
                statuses.append("fail")
                continue
            peers = rule["from"]
            if not isinstance(peers, list):
                statuses.append("unknown")
                continue
            if not peers:
                # Explicit empty `from: []` permits no peers.
                statuses.append("pass")
                continue
            statuses.append(_combine_statuses([_eval_peer(p) for p in peers]))
        return _combine_statuses(statuses)

    return _eval


_CHECK_BUILDERS: dict[
    str, Callable[[dict[str, Any]], Callable[[Resource], RuleStatus]]
] = {
    "all_attrs_true": _make_all_attrs_true,
    "attr_equals": _make_attr_equals,
    "attr_gte": _make_attr_gte,
    "attr_in": _make_attr_in,
    "attr_lte": _make_attr_lte,
    "attr_non_empty": _make_attr_non_empty,
    "attr_not_in": _make_attr_not_in,
    "blocks_empty": _make_blocks_empty,
    "cfn_iam_no_wildcard_allow": _make_cfn_iam_no_wildcard_allow,
    "cfn_s3_policy_denies_insecure_transport": _make_cfn_s3_policy_denies_insecure_transport,
    "cfn_sg_no_open_ingress_port": _make_cfn_sg_no_open_ingress_port,
    "iam_no_wildcard_allow": _make_iam_no_wildcard_allow,
    "iam_no_wildcard_principal": _make_iam_no_wildcard_principal,
    "iam_no_wildcard_resource": _make_iam_no_wildcard_resource,
    "k8s_container_attr_equals": _make_k8s_container_attr_equals,
    "k8s_container_drops_all_caps": _make_k8s_container_drops_all_caps,
    "k8s_container_image_pinned": _make_k8s_container_image_pinned,
    "k8s_container_resources_limits": _make_k8s_container_resources_limits,
    "k8s_network_policy_restricts_ingress": _make_k8s_network_policy_restricts_ingress,
    "k8s_pod_attr_equals": _make_k8s_pod_attr_equals,
    "k8s_rbac_no_cluster_admin_binding": _make_k8s_rbac_no_cluster_admin_binding,
    "k8s_rbac_no_wildcard": _make_k8s_rbac_no_wildcard,
    "nacl_no_open_ingress_port": _make_nacl_no_open_ingress_port,
    "s3_policy_denies_insecure_transport": _make_s3_policy_denies_insecure_transport,
    "sg_no_open_all_ingress": _make_sg_no_open_all_ingress,
    "sg_no_open_ingress_port": _make_sg_no_open_ingress_port,
}


def compile_declarative_rules(raw_rules: Any) -> tuple[DeclarativeRule, ...]:
    """Validate and compile declarative rule objects from ``rules.json``."""
    if not isinstance(raw_rules, list):
        raise RuleSchemaError("rules.json must contain a JSON array")

    compiled: list[DeclarativeRule] = []
    seen_ids: set[str] = set()

    for idx, entry in enumerate(raw_rules):
        label = f"rules[{idx}]"
        if not isinstance(entry, dict):
            raise RuleSchemaError(f"{label} must be a JSON object")

        rule_id = entry.get("id")
        if not isinstance(rule_id, str) or not RULE_ID_RE.fullmatch(rule_id):
            raise RuleSchemaError(
                f"{label}.id must match {RULE_ID_RE.pattern!r}, got {rule_id!r}"
            )
        if rule_id in seen_ids:
            raise RuleSchemaError(f"Duplicate rule id {rule_id!r} in rules.json")
        seen_ids.add(rule_id)

        version = entry.get("version")
        if not isinstance(version, str) or not version.strip():
            raise RuleSchemaError(f"{rule_id}: 'version' must be a non-empty string")

        provider = entry.get("provider")
        if not isinstance(provider, str) or not provider.strip():
            raise RuleSchemaError(f"{rule_id}: 'provider' must be a non-empty string")

        resource_types = entry.get("resource_types")
        if (
            not isinstance(resource_types, list)
            or not resource_types
            or not all(isinstance(rt, str) and rt.strip() for rt in resource_types)
        ):
            raise RuleSchemaError(
                f"{rule_id}: 'resource_types' must be a non-empty list of strings"
            )

        severity = entry.get("severity")
        if not isinstance(severity, str) or severity not in VALID_SEVERITIES:
            raise RuleSchemaError(
                f"{rule_id}: 'severity' must be one of {VALID_SEVERITIES}, got {severity!r}"
            )

        title = entry.get("title", "")
        if not isinstance(title, str):
            raise RuleSchemaError(f"{rule_id}: 'title' must be a string")

        message = entry.get("message", "")
        if not isinstance(message, str):
            raise RuleSchemaError(f"{rule_id}: 'message' must be a string")

        cis_control = entry.get("cis_control", "")
        if not isinstance(cis_control, str):
            raise RuleSchemaError(f"{rule_id}: 'cis_control' must be a string")

        check = entry.get("check")
        if not isinstance(check, dict):
            raise RuleSchemaError(f"{rule_id}: 'check' must be a JSON object")

        kind = check.get("kind")
        if not isinstance(kind, str) or kind not in _CHECK_BUILDERS:
            raise RuleSchemaError(
                f"{rule_id}: unsupported check kind {kind!r}; expected one of {sorted(_CHECK_BUILDERS)}"
            )

        params = check.get("params", {})
        if not isinstance(params, dict):
            raise RuleSchemaError(f"{rule_id}: check 'params' must be a JSON object")

        try:
            evaluator = _CHECK_BUILDERS[kind](params)
        except RuleSchemaError as exc:
            raise RuleSchemaError(f"{rule_id}: {exc}") from exc

        compiled.append(
            DeclarativeRule(
                id=rule_id,
                provider=provider,
                resource_types=tuple(resource_types),
                severity=severity,  # type: ignore[arg-type]
                version=version,
                evaluator=evaluator,
                message=message,
                title=title,
                cis_control=cis_control,
            )
        )

    return tuple(sorted(compiled, key=lambda r: (r.id, r.version)))
