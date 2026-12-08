"""Synthetic offline Terraform AWS plans; no real providers or live values."""

import unittest

from aidefender.terraform_plan import check_terraform_plan


def change(kind, after, *, unknown=None, actions=("create",), **extra):
    return {
        "type": kind,
        "mode": "managed",
        "address": "synthetic.address-marker",
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "change": {"after": after, "after_unknown": unknown or {}, "actions": list(actions)},
        **extra,
    }


def plan(*resources, **extra):
    return {"format_version": "1.2", "resource_changes": list(resources), **extra}


def found(data):
    return [(item.rule, item.severity, item.line) for item in check_terraform_plan(data)]


def modern(**extra):
    return {"cidr_ipv4": "0.0.0.0/0", "ip_protocol": "tcp", "from_port": 22, "to_port": 22, **extra}


_BLOCK = {
    "block_public_acls": True, "ignore_public_acls": True,
    "block_public_policy": True, "restrict_public_buckets": True,
}


class TerraformPlanChecks(unittest.TestCase):
    def test_public_ipv4_and_ipv6_on_new_and_replacement_rules(self):
        kind = "aws_vpc_security_group_ingress_rule"
        data = plan(change(kind, modern()), change(kind, modern(
            cidr_ipv4=None, cidr_ipv6="::/0", ip_protocol="06", from_port=3300, to_port=3390,
        ), actions=("delete", "create")))
        self.assertEqual(found(data), [("TF-AWS-SSH-PUBLIC", "high", 1), ("TF-AWS-RDP-PUBLIC", "high", 2)])
        self.assertNotIn("synthetic.address-marker", repr(check_terraform_plan(data)))
        self.assertTrue(all(item.path == "terraform-plan" for item in check_terraform_plan(data)))

    def test_all_protocols_without_ports_and_inline_rules(self):
        data = plan(change("aws_security_group", {"ingress": [
            {"protocol": "-1", "ipv6_cidr_blocks": ["::/0"]},
            {"protocol": "tcp", "cidr_blocks": ["198.51.100.0/24"], "from_port": 22, "to_port": 23},
        ]}, actions=("update",)))
        self.assertEqual(found(data), [("TF-AWS-SSH-PUBLIC", "high", 1), ("TF-AWS-RDP-PUBLIC", "high", 1)])

    def test_changes_outside_exposure_scope_do_not_trigger(self):
        modern_kind = "aws_vpc_security_group_ingress_rule"
        data = plan(
            change(modern_kind, modern(cidr_ipv4="198.51.100.3/32")),
            change(modern_kind, modern(ip_protocol="icmp", from_port=-1, to_port=-1)),
            change(modern_kind, modern(from_port=443, to_port=443)),
            change(modern_kind, modern(cidr_ipv4=None, referenced_security_group_id="synthetic-group")),
            change("aws_security_group_rule", {"type": "egress", "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}),
            change(modern_kind, modern(), actions=("no-op",)),
            change(modern_kind, None, actions=("delete",)),
            change(modern_kind, modern(), mode="data"),
            change("unrelated_fixture_type", {}, mode="managed"),
            change("aws_security_group", {"ingress": []}),
        )
        self.assertEqual(found(data), [])

    def test_unknown_and_missing_values_are_not_read_as_safe_or_public(self):
        kind = "aws_vpc_security_group_ingress_rule"
        data = plan(
            change(kind, modern(), unknown={"cidr_ipv4": True}),
            change(kind, modern(ip_protocol=None), unknown={"ip_protocol": True}),
            change(kind, modern(from_port=None)),
            change(kind, modern(cidr_ipv4=None, prefix_list_id="synthetic-prefix")),
            change("aws_security_group", {}, unknown={"ingress": True}),
            change(kind, modern(cidr_ipv4=None, referenced_security_group_id=True)),
        )
        self.assertEqual(found(data), [("TF-PLAN-UNRESOLVED", "medium", line) for line in range(1, 7)])

    def test_nested_known_exposure_is_kept_alongside_another_unknown_rule(self):
        data = plan(change("aws_security_group", {"ingress": [
            {"protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"], "from_port": 22, "to_port": 22},
            {"protocol": "tcp", "cidr_blocks": ["198.51.100.0/24", None], "from_port": 3389, "to_port": 3389},
        ]}, unknown={"ingress": [{}, {"cidr_blocks": [False, True]}]}))
        self.assertEqual(found(data), [("TF-AWS-SSH-PUBLIC", "high", 1), ("TF-PLAN-UNRESOLVED", "medium", 1)])

    def test_s3_reports_disabled_protection_without_claiming_effective_access(self):
        data = plan(
            change("aws_s3_bucket_public_access_block", {**_BLOCK, "block_public_acls": False}),
            change("aws_s3_account_public_access_block", _BLOCK, unknown={"ignore_public_acls": True}),
            change("aws_s3_bucket_public_access_block", None, actions=("delete",)),
            change("aws_s3_bucket_public_access_block", _BLOCK),
        )
        self.assertEqual(found(data), [("TF-S3-BLOCK-PUBLIC-ACLS-OFF", "medium", 1),
                                      ("TF-PLAN-UNRESOLVED", "medium", 2),
                                      ("TF-S3-ACCESS-BLOCK-DELETE", "medium", 3)])

    def test_s3_public_canned_acl_and_hidden_acl_review(self):
        data = plan(
            change("aws_s3_bucket", {"acl": "public-read"}, actions=("update",)),
            change("aws_s3_bucket_acl", {"acl": "public-read-write"}),
            change("aws_s3_bucket_acl", {}, unknown={"acl": True}),
            change("aws_s3_bucket_acl", {"acl": "private"}),
            change("aws_s3_bucket", {}),
        )
        self.assertEqual(found(data), [("TF-S3-PUBLIC-CANNED-ACL", "high", 1),
                                      ("TF-S3-PUBLIC-CANNED-ACL", "high", 2),
                                      ("TF-PLAN-UNRESOLVED", "medium", 3)])

    def test_flags_errored_deferred_and_missing_resource_change_lists(self):
        for data in (
            plan(errored=True), plan(complete=False), plan(deferred_changes=[{}]),
            {"format_version": "1.0", "planned_values": {}},
        ):
            self.assertEqual(found(data), [("TF-PLAN-INCOMPLETE", "medium", 1)])

    def test_bad_envelope_raises_sanitized_error(self):
        for data in (
            {"format_version": "2.0", "resource_changes": []},
            {"format_version": "1.0", "values": {"synthetic-private": "sample"}},
            plan(change("aws_s3_bucket_acl", {}, actions=(True,))),
            plan(errored="synthetic-private"),
        ):
            with self.assertRaises(ValueError) as error:
                check_terraform_plan(data)
            self.assertNotIn("synthetic-private", str(error.exception))


if __name__ == "__main__":
    unittest.main()
