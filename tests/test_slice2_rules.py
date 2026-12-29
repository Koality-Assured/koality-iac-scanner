"""Pass/fail/unknown tests for every rule in aws-cloudformation-v1 and kubernetes-v1."""

from __future__ import annotations

from typing import Any

import pytest

from iac_scanner.models import Resource
from iac_scanner.pack import default_pack_dir_for_dialect, load_rule_pack


def _cfn_rules() -> dict[str, Any]:
    pack = load_rule_pack(default_pack_dir_for_dialect("cloudformation"))
    assert pack.name == "aws-cloudformation-v1"
    assert pack.version == "1.0.0"
    return {r.id: r for r in pack.rules}


def _k8s_rules() -> dict[str, Any]:
    pack = load_rule_pack(default_pack_dir_for_dialect("kubernetes"))
    assert pack.name == "kubernetes-v1"
    assert pack.version == "1.0.0"
    return {r.id: r for r in pack.rules}


def _cfn_res(res_type: str, props: dict[str, Any], name: str = "Res") -> Resource:
    return Resource(
        provider="aws",
        resource_type=res_type,
        name=name,
        address=f"{res_type}.{name}",
        attributes={"Type": res_type, "Properties": props},
        file_path="stack.yaml",
        start_line=1,
        end_line=5,
    )


def _k8s_res(kind: str, body: dict[str, Any], name: str = "demo") -> Resource:
    doc = {"apiVersion": "v1", "kind": kind, "metadata": {"name": name}, **body}
    return Resource(
        provider="kubernetes",
        resource_type=kind,
        name=name,
        address=f"{kind}.{name}",
        attributes=doc,
        file_path="manifest.yaml",
        start_line=1,
        end_line=5,
    )


def _pod(
    *,
    pod_spec_extra: dict[str, Any] | None = None,
    container_extra: dict[str, Any] | None = None,
    image: Any = "ghcr.io/example/app:1.0.0",
) -> Resource:
    container: dict[str, Any] = {"name": "app"}
    if image is not None:
        container["image"] = image
    if container_extra:
        container.update(container_extra)
    spec: dict[str, Any] = {"containers": [container]}
    if pod_spec_extra:
        spec.update(pod_spec_extra)
    return _k8s_res("Pod", {"spec": spec})


@pytest.mark.parametrize(
    "rule_id,pass_res,fail_res,unk_res",
    [
        (
            "KIAC-CFN-001",
            _cfn_res(
                "AWS::S3::Bucket", {"VersioningConfiguration": {"Status": "Enabled"}}
            ),
            _cfn_res(
                "AWS::S3::Bucket", {"VersioningConfiguration": {"Status": "Suspended"}}
            ),
            _cfn_res(
                "AWS::S3::Bucket",
                {"VersioningConfiguration": {"Status": {"Ref": "Ver"}}},
            ),
        ),
        (
            "KIAC-CFN-002",
            _cfn_res(
                "AWS::S3::Bucket",
                {
                    "PublicAccessBlockConfiguration": {
                        "BlockPublicAcls": True,
                        "BlockPublicPolicy": True,
                        "IgnorePublicAcls": True,
                        "RestrictPublicBuckets": True,
                    }
                },
            ),
            _cfn_res(
                "AWS::S3::Bucket",
                {
                    "PublicAccessBlockConfiguration": {
                        "BlockPublicAcls": False,
                        "BlockPublicPolicy": True,
                        "IgnorePublicAcls": True,
                        "RestrictPublicBuckets": True,
                    }
                },
            ),
            _cfn_res("AWS::S3::Bucket", {}),
        ),
        (
            "KIAC-CFN-003",
            _cfn_res(
                "AWS::S3::Bucket",
                {
                    "BucketEncryption": {
                        "ServerSideEncryptionConfiguration": [
                            {
                                "ServerSideEncryptionByDefault": {
                                    "SSEAlgorithm": "AES256"
                                }
                            }
                        ]
                    }
                },
            ),
            _cfn_res(
                "AWS::S3::Bucket",
                {
                    "BucketEncryption": {
                        "ServerSideEncryptionConfiguration": [
                            {"ServerSideEncryptionByDefault": {"SSEAlgorithm": "NONE"}}
                        ]
                    }
                },
            ),
            _cfn_res("AWS::S3::Bucket", {}),
        ),
        (
            "KIAC-CFN-004",
            _cfn_res("AWS::S3::Bucket", {"AccessControl": "Private"}),
            _cfn_res("AWS::S3::Bucket", {"AccessControl": "PublicRead"}),
            _cfn_res("AWS::S3::Bucket", {"AccessControl": {"Ref": "Acl"}}),
        ),
        (
            "KIAC-CFN-005",
            _cfn_res("AWS::EC2::Volume", {"Encrypted": True}),
            _cfn_res("AWS::EC2::Volume", {"Encrypted": False}),
            _cfn_res("AWS::EC2::Volume", {"Encrypted": {"Fn::If": ["C", True, False]}}),
        ),
        (
            "KIAC-CFN-006",
            _cfn_res(
                "AWS::EC2::SecurityGroup",
                {
                    "SecurityGroupIngress": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "CidrIp": "10.0.0.0/8",
                        }
                    ]
                },
            ),
            _cfn_res(
                "AWS::EC2::SecurityGroupIngress",
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "CidrIp": "0.0.0.0/0",
                },
            ),
            _cfn_res(
                "AWS::EC2::SecurityGroupIngress",
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "CidrIp": {"Ref": "Cidr"},
                },
            ),
        ),
        (
            "KIAC-CFN-007",
            _cfn_res(
                "AWS::EC2::SecurityGroup",
                {
                    "SecurityGroupIngress": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 3389,
                            "ToPort": 3389,
                            "SourceSecurityGroupId": "sg-123",
                        }
                    ]
                },
            ),
            _cfn_res(
                "AWS::EC2::SecurityGroupIngress",
                {"IpProtocol": "-1", "CidrIpv6": "::/0"},
            ),
            _cfn_res("AWS::EC2::SecurityGroup", {}),
        ),
        (
            "KIAC-CFN-008",
            _cfn_res("AWS::CloudTrail::Trail", {"EnableLogFileValidation": True}),
            _cfn_res("AWS::CloudTrail::Trail", {"EnableLogFileValidation": False}),
            _cfn_res("AWS::CloudTrail::Trail", {}),
        ),
        (
            "KIAC-CFN-009",
            _cfn_res("AWS::CloudTrail::Trail", {"IsMultiRegionTrail": True}),
            _cfn_res("AWS::CloudTrail::Trail", {"IsMultiRegionTrail": False}),
            _cfn_res(
                "AWS::CloudTrail::Trail", {"IsMultiRegionTrail": {"Ref": "Multi"}}
            ),
        ),
        (
            "KIAC-CFN-010",
            _cfn_res(
                "AWS::IAM::Policy",
                {
                    "PolicyDocument": {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Action": "s3:GetObject",
                                "Resource": "arn:aws:s3:::b/*",
                            }
                        ]
                    }
                },
            ),
            _cfn_res(
                "AWS::IAM::Role",
                {
                    "Policies": [
                        {
                            "PolicyName": "bad",
                            "PolicyDocument": {
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": ["*"],
                                        "Resource": "*",
                                    }
                                ]
                            },
                        }
                    ]
                },
            ),
            _cfn_res("AWS::IAM::Role", {}),
        ),
        (
            "KIAC-CFN-011",
            _cfn_res("AWS::RDS::DBInstance", {"StorageEncrypted": True}),
            _cfn_res("AWS::RDS::DBInstance", {"StorageEncrypted": False}),
            _cfn_res("AWS::RDS::DBInstance", {}),
        ),
        (
            "KIAC-CFN-012",
            _cfn_res(
                "AWS::S3::BucketPolicy",
                {
                    "PolicyDocument": {
                        "Statement": [
                            {
                                "Effect": "Deny",
                                "Principal": "*",
                                "Action": "s3:*",
                                "Resource": [
                                    "arn:aws:s3:::demo",
                                    "arn:aws:s3:::demo/*",
                                ],
                                "Condition": {"Bool": {"aws:SecureTransport": False}},
                            }
                        ]
                    }
                },
            ),
            _cfn_res(
                "AWS::S3::BucketPolicy",
                {
                    "PolicyDocument": {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": "*",
                                "Action": "s3:GetObject",
                                "Resource": "*",
                            }
                        ]
                    }
                },
            ),
            _cfn_res(
                "AWS::S3::BucketPolicy",
                {
                    "PolicyDocument": {
                        "Statement": [
                            {
                                "Effect": "Deny",
                                "Principal": "*",
                                "Action": "s3:*",
                                "Resource": [
                                    {"Fn::GetAtt": ["Logs", "Arn"]},
                                    {"Fn::Sub": "${Logs.Arn}/*"},
                                ],
                                "Condition": {"Bool": {"aws:SecureTransport": False}},
                            }
                        ]
                    }
                },
            ),
        ),
    ],
)
def test_cfn_rules_pass_fail_unknown(
    rule_id: str, pass_res: Resource, fail_res: Resource, unk_res: Resource
) -> None:
    rules = _cfn_rules()
    rule = rules[rule_id]
    assert rule.evaluate_resource(pass_res) == "pass", f"{rule_id} pass failed"
    assert rule.evaluate_resource(fail_res) == "fail", f"{rule_id} fail failed"
    assert rule.evaluate_resource(unk_res) == "unknown", f"{rule_id} unknown failed"


@pytest.mark.parametrize(
    "rule_id,pass_res,fail_res,unk_res",
    [
        (
            "KIAC-K8S-001",
            _pod(container_extra={"securityContext": {"privileged": False}}),
            _pod(container_extra={"securityContext": {"privileged": True}}),
            _pod(),
        ),
        (
            "KIAC-K8S-002",
            _pod(
                container_extra={"securityContext": {"allowPrivilegeEscalation": False}}
            ),
            _pod(
                container_extra={"securityContext": {"allowPrivilegeEscalation": True}}
            ),
            _pod(),
        ),
        (
            "KIAC-K8S-003",
            _pod(pod_spec_extra={"securityContext": {"runAsNonRoot": True}}),
            _pod(
                pod_spec_extra={"securityContext": {"runAsNonRoot": True}},
                container_extra={"securityContext": {"runAsNonRoot": False}},
            ),
            _pod(),
        ),
        (
            "KIAC-K8S-004",
            _pod(container_extra={"securityContext": {"readOnlyRootFilesystem": True}}),
            _pod(
                container_extra={"securityContext": {"readOnlyRootFilesystem": False}}
            ),
            _pod(),
        ),
        (
            "KIAC-K8S-005",
            _pod(pod_spec_extra={"hostNetwork": False}),
            _pod(pod_spec_extra={"hostNetwork": True}),
            _pod(),
        ),
        (
            "KIAC-K8S-006",
            _pod(pod_spec_extra={"hostPID": False}),
            _pod(pod_spec_extra={"hostPID": True}),
            _pod(),
        ),
        (
            "KIAC-K8S-007",
            _pod(pod_spec_extra={"hostIPC": False}),
            _pod(pod_spec_extra={"hostIPC": True}),
            _pod(),
        ),
        (
            "KIAC-K8S-008",
            _pod(
                container_extra={
                    "resources": {"limits": {"cpu": "250m", "memory": "128Mi"}}
                }
            ),
            _pod(container_extra={"resources": {"limits": {"cpu": "250m"}}}),
            _pod(),
        ),
        (
            "KIAC-K8S-009",
            _pod(image=f"ghcr.io/example/app@sha256:{'a' * 64}"),
            _pod(image="nginx:latest"),
            _pod(image=None),
        ),
        (
            "KIAC-K8S-010",
            _pod(
                container_extra={"securityContext": {"capabilities": {"drop": ["ALL"]}}}
            ),
            _pod(
                container_extra={
                    "securityContext": {"capabilities": {"drop": ["NET_RAW"]}}
                }
            ),
            _pod(),
        ),
        (
            "KIAC-K8S-011",
            _k8s_res(
                "Role",
                {
                    "rules": [
                        {"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}
                    ]
                },
            ),
            _k8s_res(
                "ClusterRole",
                {
                    "rules": [
                        {"apiGroups": ["*"], "resources": ["pods"], "verbs": ["get"]}
                    ]
                },
            ),
            _k8s_res("Role", {}),
        ),
        (
            "KIAC-K8S-012",
            _k8s_res("RoleBinding", {"roleRef": {"kind": "Role", "name": "reader"}}),
            _k8s_res(
                "ClusterRoleBinding",
                {"roleRef": {"kind": "ClusterRole", "name": "cluster-admin"}},
            ),
            _k8s_res("RoleBinding", {}),
        ),
        (
            "KIAC-K8S-013",
            _k8s_res(
                "NetworkPolicy", {"spec": {"policyTypes": ["Ingress"], "ingress": []}}
            ),
            _k8s_res(
                "NetworkPolicy", {"spec": {"policyTypes": ["Ingress"], "ingress": [{}]}}
            ),
            _k8s_res("NetworkPolicy", {"spec": {"policyTypes": ["Ingress"]}}),
        ),
        (
            "KIAC-K8S-014",
            _pod(pod_spec_extra={"automountServiceAccountToken": False}),
            _pod(pod_spec_extra={"automountServiceAccountToken": True}),
            _pod(),
        ),
    ],
)
def test_k8s_rules_pass_fail_unknown(
    rule_id: str, pass_res: Resource, fail_res: Resource, unk_res: Resource
) -> None:
    rules = _k8s_rules()
    rule = rules[rule_id]
    assert rule.evaluate_resource(pass_res) == "pass", f"{rule_id} pass failed"
    assert rule.evaluate_resource(fail_res) == "fail", f"{rule_id} fail failed"
    assert rule.evaluate_resource(unk_res) == "unknown", f"{rule_id} unknown failed"


def test_k8s_cronjob_and_deployment_nested_specs() -> None:
    rules = _k8s_rules()
    cron = _k8s_res(
        "CronJob",
        {
            "spec": {
                "jobTemplate": {
                    "spec": {
                        "template": {
                            "spec": {
                                "containers": [
                                    {
                                        "name": "job",
                                        "image": "busybox:1.36",
                                        "securityContext": {"privileged": True},
                                    }
                                ]
                            }
                        }
                    }
                }
            }
        },
    )
    assert rules["KIAC-K8S-001"].evaluate_resource(cron) == "fail"
    assert rules["KIAC-K8S-009"].evaluate_resource(cron) == "pass"
