"""Tests for Kubernetes manifest parsing (multi-doc YAML, JSON, List, hardening)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from iac_scanner.parsers.errors import ParseError
from iac_scanner.parsers.kubernetes import (
    SUPPORTED_K8S_KINDS,
    parse_k8s_directory,
    parse_k8s_file,
    parse_k8s_json_text,
    parse_k8s_yaml_text,
)
from iac_scanner.paths import PathSecurityError

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def test_parse_k8s_basic_directory_and_list_expansion() -> None:
    model = parse_k8s_directory(FIXTURES_DIR / "k8s_basic")
    assert model.files_scanned == ("extras.json", "workloads.yaml")
    assert [r.address for r in model.resources] == [
        "ConfigMap.prod.app-config",
        "Service.prod.web-svc",
        "Deployment.prod.web-safe",
        "NetworkPolicy.prod.allow-frontend",
        "Role.prod.reader",
        "RoleBinding.prod.reader-binding",
    ]
    for res in model.resources:
        assert res.provider == "kubernetes"
        assert res.start_line >= 1
        assert res.end_line >= res.start_line

    # Verify List items received distinct line spans.
    cm, svc = model.resources[0], model.resources[1]
    assert cm.start_line < svc.start_line


def test_parse_k8s_all_supported_kinds() -> None:
    docs = []
    for kind in sorted(SUPPORTED_K8S_KINDS):
        api_version = "v1"
        if kind in ("Deployment", "StatefulSet", "DaemonSet"):
            api_version = "apps/v1"
        elif kind in ("Job", "CronJob"):
            api_version = "batch/v1"
        elif kind in ("Ingress", "NetworkPolicy"):
            api_version = "networking.k8s.io/v1"
        elif kind in ("Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"):
            api_version = "rbac.authorization.k8s.io/v1"
        docs.append(
            f"apiVersion: {api_version}\nkind: {kind}\nmetadata:\n  name: test-{kind.lower()}\n"
        )
    resources = parse_k8s_yaml_text("---\n".join(docs), "all_kinds.yaml")
    assert {r.resource_type for r in resources} == SUPPORTED_K8S_KINDS


def test_parse_k8s_empty_yaml_docs_skipped() -> None:
    yaml_text = """---
# leading empty doc
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: real-cm
---

---
"""
    resources = parse_k8s_yaml_text(yaml_text, "empty_docs.yaml")
    assert len(resources) == 1
    assert resources[0].address == "ConfigMap.real-cm"


def test_parse_k8s_json_list_expansion() -> None:
    text = """{
  "apiVersion": "v1",
  "kind": "PodList",
  "items": [
    {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "a", "namespace": "ns1"}},
    {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "b", "namespace": "ns1"}}
  ]
}
"""
    resources = parse_k8s_json_text(text, "pods.json")
    assert [r.address for r in resources] == ["Pod.ns1.a", "Pod.ns1.b"]
    assert resources[0].start_line == 5
    assert resources[1].start_line == 6


def test_parse_k8s_rejects_non_dict_doc() -> None:
    with pytest.raises(ParseError, match="must be a mapping"):
        parse_k8s_yaml_text("- just\n- a\n- list\n", "list.yaml")
    with pytest.raises(ParseError, match="top-level object"):
        parse_k8s_json_text('["not", "an", "object"]', "arr.json")


@pytest.mark.parametrize(
    "bad_yaml,match",
    [
        ("kind: Pod\nmetadata:\n  name: a\n", "missing 'apiVersion'"),
        ("apiVersion: v1\nmetadata:\n  name: a\n", "missing 'kind'"),
        ("apiVersion: v1\nkind: Pod\n", "missing 'metadata'"),
        ("apiVersion: v1\nkind: Pod\nmetadata: {}\n", "metadata.name"),
        (
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: a\n  name: b\n",
            "Duplicate YAML mapping key",
        ),
        (
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: !Ref Foo\n",
            "Disallowed YAML tag",
        ),
        (
            "apiVersion: v1\nkind: Pod\nmetadata: &m\n  name: a\nlabels: *m\n",
            "anchor|alias",
        ),
        (
            'apiVersion: v1\nkind: Pod\nmetadata:\n  name: a\nextra: !!python/object/apply:os.system ["id"]\n',
            "Disallowed YAML tag|malformed YAML",
        ),
    ],
)
def test_parse_k8s_rejects_malformed_and_adversarial_yaml(
    bad_yaml: str, match: str
) -> None:
    with pytest.raises(ParseError, match=match):
        parse_k8s_yaml_text(bad_yaml, "bad.yaml")


def test_parse_k8s_rejects_duplicate_addresses_in_multidoc() -> None:
    text = """apiVersion: v1
kind: ConfigMap
metadata:
  name: dup
  namespace: default
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: dup
  namespace: default
"""
    with pytest.raises(ParseError, match="Duplicate resource address"):
        # parse_k8s_directory enforces uniqueness across resources
        tmp = FIXTURES_DIR.parent / "_tmp_k8s_dup_test"
        tmp.mkdir(exist_ok=True)
        try:
            (tmp / "dup.yaml").write_text(text, encoding="utf-8")
            parse_k8s_directory(tmp)
        finally:
            for p in tmp.iterdir():
                p.unlink()
            tmp.rmdir()


def test_parse_k8s_rejects_symlink_or_junction(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "pod.yaml"
    secret.write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\n", encoding="utf-8"
    )

    scan_root = tmp_path / "scan"
    scan_root.mkdir()
    link_dir = scan_root / "linked"

    created = False
    if os.name == "nt":
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_dir), str(outside)],
            capture_output=True,
            check=False,
        )
        created = proc.returncode == 0
    else:
        os.symlink(outside, link_dir, target_is_directory=True)
        created = True

    if not created:
        pytest.skip("Could not create junction/symlink in this environment")

    with pytest.raises((PathSecurityError, ParseError)):
        parse_k8s_file(link_dir / "pod.yaml", scan_root)


def test_auto_detect_does_not_misclassify_non_iac_resources_or_partial_k8s(
    tmp_path: Path,
) -> None:
    from iac_scanner.parsers.detect import parse_directory

    (tmp_path / "app.json").write_text(
        '{"Resources": {"not": "cfn"}}', encoding="utf-8"
    )
    (tmp_path / "meta.yaml").write_text("apiVersion: example/v1\n", encoding="utf-8")
    model = parse_directory(tmp_path, dialect="auto")
    assert model.resources == ()
    assert model.files_scanned == ()
