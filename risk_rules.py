"""قاعدة معرفة CloudGuard للقواعد المدعومة.

وصف القاعدة مأخوذ من نتيجة فحص test.tf الفعلية.
قيم Impact وExploitability تقديرات داخلية لـ CloudGuard، وتحتاج مراجعة قبل عرضها كنتيجة رسمية.
كل قيمة لها صيغة: (الدرجة، السبب، مستوى الثقة).
"""
from dataclasses import dataclass
from typing import Optional, Tuple

Rated = Optional[Tuple[int, str, str]]


@dataclass(frozen=True)
class RuleProfile:
    checkov_description: str
    exposure: Rated = None
    impact: Rated = None
    exploitability: Rated = None


RULES = {
    "CKV_AWS_20": RuleProfile(
        checkov_description="S3 Bucket has an ACL defined which allows public READ access.",
        exposure=(3, "A public-read ACL is configured in IaC; effective AWS public accessibility is not evaluated.", "HIGH"),
        impact=(2, "A configured public-read ACL may permit unauthorized reads if effective access controls allow it; data sensitivity is not inferred.", "MEDIUM"),
        exploitability=(3, "If effective, public reads may not require authenticated AWS credentials; effective controls were not evaluated.", "HIGH"),
    ),
    "CKV_AWS_57": RuleProfile(
        checkov_description="S3 Bucket has an ACL defined which allows public WRITE access.",
        exposure=(3, "A public-write ACL is configured in IaC; effective AWS public accessibility is not evaluated.", "HIGH"),
        impact=(3, "A configured public-write ACL may permit unauthorized content changes or deletion if effective access controls allow it.", "MEDIUM"),
        exploitability=(3, "If effective, public writes may not require authenticated AWS credentials; effective controls were not evaluated.", "HIGH"),
    ),
    "CKV2_AWS_6": RuleProfile(
        checkov_description="Ensure that S3 bucket has a Public Access block",
        exposure=(1, "Bucket-level Public Access Block was not found in the scanned IaC; this alone does not establish public access.", "LOW"),
        exploitability=(1, "Another ACL or policy may be needed to grant access; effective AWS access was not evaluated.", "LOW"),
    ),
    "CKV_AWS_18": RuleProfile(
        checkov_description="Ensure the S3 bucket has access logging enabled",
        impact=(1, "Missing server access logs reduces request visibility and may hinder incident investigation; it does not establish data exposure.", "MEDIUM"),
    ),
    "CKV_AWS_21": RuleProfile(
        checkov_description="Ensure all data stored in the S3 bucket have versioning enabled",
        impact=(1, "Without bucket versioning, overwrites or deletes may be harder to recover from; other backups are not evaluated.", "MEDIUM"),
    ),
    "CKV2_AWS_62": RuleProfile(
        checkov_description="Ensure S3 buckets should have event notifications enabled",
        impact=(1, "Missing event notifications may remove an event-delivery path used by downstream detection workflows; other monitoring is not evaluated.", "LOW"),
    ),
    "CKV2_AWS_61": RuleProfile(
        checkov_description="Ensure that an S3 bucket has a lifecycle configuration",
        impact=(0, "No lifecycle configuration was detected. The finding may affect retention or storage-cost management; it establishes no direct security consequence.", "MEDIUM"),
    ),
    "CKV_AWS_144": RuleProfile(
        checkov_description="Ensure that S3 bucket has cross-region replication enabled",
        impact=(1, "Without cross-region replication, recovery may take longer after a regional failure; other backups and recovery controls are not evaluated.", "LOW"),
    ),
    "CKV_AWS_145": RuleProfile(
        checkov_description="Ensure that S3 buckets are encrypted with KMS by default",
        impact=(2, "KMS-based encryption is not configured by this IaC finding; S3-managed encryption may still protect objects. Impact depends on an organizational KMS or customer-managed-key requirement.", "MEDIUM"),
        exploitability=(1, "Exploitation still requires authorized access to the storage resource.", "MEDIUM"),
    ),
}
