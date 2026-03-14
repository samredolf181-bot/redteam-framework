"""
RedTeam Framework - Module: cloud/aws_enum
AWS environment enumeration using Pacu and boto3.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List

from framework.modules.base import BaseModule, Finding, ModuleResult, Severity


class AWSEnumModule(BaseModule):

    def info(self) -> Dict[str, Any]:
        return {
            "name": "aws_enum",
            "description": (
                "Enumerate AWS environment: IAM users/roles/policies, S3 buckets, "
                "EC2 instances, Lambda functions, and more. "
                "Uses boto3 directly with provided credentials."
            ),
            "author": "RTF Core Team",
            "category": "cloud",
            "version": "1.1",
            "references": [
                "https://github.com/RhinoSecurityLabs/pacu",
                "https://github.com/andresriancho/enumerate-iam",
                "https://boto3.amazonaws.com/v1/documentation/api/latest/index.html",
            ],
            "tags": ["aws", "cloud", "enumeration"],
        }

    def _declare_options(self) -> None:
        self._register_option("access_key_id", "AWS Access Key ID", required=True)
        self._register_option("secret_access_key", "AWS Secret Access Key", required=True)
        self._register_option("session_token", "AWS Session Token (optional, for temp creds)", required=False, default="")
        self._register_option("region", "AWS region", required=False, default="us-east-1")
        self._register_option(
            "checks",
            "Comma-separated checks: iam,s3,ec2,lambda,rds,secrets",
            required=False,
            default="iam,s3,ec2,lambda",
        )
        self._register_option("output_file", "Save findings to JSON file", required=False, default="")

    async def run(self) -> ModuleResult:
        access_key: str = self.get("access_key_id")
        secret_key: str = self.get("secret_access_key")
        session_token: str = self.get("session_token")
        region: str = self.get("region")
        checks: List[str] = [c.strip() for c in self.get("checks").split(",")]
        output_file: str = self.get("output_file")

        try:
            import boto3
            from botocore.exceptions import ClientError, NoCredentialsError
        except ImportError:
            return ModuleResult(
                success=False,
                error="boto3 is not installed. Run: pip install boto3"
            )

        # Build session kwargs
        session_kwargs: Dict[str, str] = {
            "aws_access_key_id": access_key,
            "aws_secret_access_key": secret_key,
            "region_name": region,
        }
        if session_token:
            session_kwargs["aws_session_token"] = session_token

        session = boto3.Session(**session_kwargs)

        results: Dict[str, Any] = {}
        findings: List[Finding] = []

        # ── Identity check ────────────────────────────────────────────
        try:
            sts = session.client("sts")
            identity = sts.get_caller_identity()
            account_id = identity.get("Account", "unknown")
            arn = identity.get("Arn", "unknown")
            results["identity"] = {"account": account_id, "arn": arn}
            self.log.info(f"AWS Identity: {arn}")
            findings.append(
                self.make_finding(
                    title=f"AWS credentials valid — Account: {account_id}",
                    target="aws",
                    severity=Severity.INFO,
                    description=f"Identity ARN: {arn}",
                    evidence={"account": account_id, "arn": arn},
                    tags=["aws", "identity"],
                )
            )
        except Exception as exc:
            return ModuleResult(success=False, error=f"STS identity check failed: {exc}")

        # ── IAM ──────────────────────────────────────────────────────
        if "iam" in checks:
            try:
                iam = session.client("iam")
                users = iam.list_users().get("Users", [])
                results["iam_users"] = [u["UserName"] for u in users]
                if users:
                    findings.append(
                        self.make_finding(
                            title=f"IAM: {len(users)} user accounts discovered",
                            target="aws:iam",
                            severity=Severity.MEDIUM,
                            description="Enumerated IAM users in the account.",
                            evidence={"users": results["iam_users"]},
                            tags=["aws", "iam"],
                        )
                    )
                roles = iam.list_roles().get("Roles", [])
                results["iam_roles"] = [r["RoleName"] for r in roles]
            except Exception as exc:
                self.log.warning(f"IAM enumeration partial failure: {exc}")

        # ── S3 ───────────────────────────────────────────────────────
        if "s3" in checks:
            try:
                s3 = session.client("s3")
                buckets = s3.list_buckets().get("Buckets", [])
                results["s3_buckets"] = [b["Name"] for b in buckets]
                if buckets:
                    findings.append(
                        self.make_finding(
                            title=f"S3: {len(buckets)} buckets discovered",
                            target="aws:s3",
                            severity=Severity.MEDIUM,
                            description="Enumerated S3 buckets. Check for public access.",
                            evidence={"buckets": results["s3_buckets"]},
                            tags=["aws", "s3", "storage"],
                        )
                    )
                # Check for public buckets
                for bucket_name in results["s3_buckets"][:20]:
                    try:
                        acl = s3.get_bucket_acl(Bucket=bucket_name)
                        for grant in acl.get("Grants", []):
                            grantee = grant.get("Grantee", {})
                            if grantee.get("URI", "").endswith("AllUsers"):
                                findings.append(
                                    self.make_finding(
                                        title=f"PUBLIC S3 bucket: {bucket_name}",
                                        target=f"aws:s3:{bucket_name}",
                                        severity=Severity.HIGH,
                                        description="Bucket is publicly accessible via AllUsers ACL.",
                                        evidence={"bucket": bucket_name},
                                        tags=["aws", "s3", "public", "exposure"],
                                    )
                                )
                    except Exception:
                        pass
            except Exception as exc:
                self.log.warning(f"S3 enumeration partial failure: {exc}")

        # ── EC2 ──────────────────────────────────────────────────────
        if "ec2" in checks:
            try:
                ec2 = session.client("ec2")
                resp = ec2.describe_instances()
                instances = []
                for reservation in resp.get("Reservations", []):
                    for inst in reservation.get("Instances", []):
                        instances.append({
                            "id": inst.get("InstanceId"),
                            "type": inst.get("InstanceType"),
                            "state": inst.get("State", {}).get("Name"),
                            "public_ip": inst.get("PublicIpAddress"),
                            "private_ip": inst.get("PrivateIpAddress"),
                        })
                results["ec2_instances"] = instances
                if instances:
                    findings.append(
                        self.make_finding(
                            title=f"EC2: {len(instances)} instances discovered",
                            target="aws:ec2",
                            severity=Severity.INFO,
                            description="Discovered EC2 instances in the account.",
                            evidence={"instances": instances[:10]},
                            tags=["aws", "ec2"],
                        )
                    )
            except Exception as exc:
                self.log.warning(f"EC2 enumeration partial failure: {exc}")

        # ── Lambda ───────────────────────────────────────────────────
        if "lambda" in checks:
            try:
                lam = session.client("lambda")
                functions = lam.list_functions().get("Functions", [])
                results["lambda_functions"] = [f["FunctionName"] for f in functions]
                if functions:
                    findings.append(
                        self.make_finding(
                            title=f"Lambda: {len(functions)} functions discovered",
                            target="aws:lambda",
                            severity=Severity.INFO,
                            description="Enumerated Lambda functions.",
                            evidence={"functions": results["lambda_functions"]},
                            tags=["aws", "lambda"],
                        )
                    )
            except Exception as exc:
                self.log.warning(f"Lambda enumeration partial failure: {exc}")

        if output_file:
            with open(output_file, "w") as fh:
                json.dump(results, fh, indent=2, default=str)

        return ModuleResult(
            success=True,
            output=results,
            findings=findings,
        )
