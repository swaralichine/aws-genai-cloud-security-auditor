from scanners.iam_scanner import scan_iam_policy_detailed, scan_role_trust_policy_detailed


def test_admin_policy_is_critical():
    result = scan_iam_policy_detailed({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}, "test")
    assert any(item.control_id == "IAM-001" and item.severity == "CRITICAL" for item in result["findings"])


def test_read_only_list_policy_does_not_fail_only_for_resource_star():
    result = scan_iam_policy_detailed({"Statement": [{"Effect": "Allow", "Action": ["iam:ListUsers", "iam:GetUser"], "Resource": "*"}]}, "test")
    assert result["findings"] == []


def test_passrole_star_is_critical():
    result = scan_iam_policy_detailed({"Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]}, "test")
    assert any(item.control_id == "IAM-006" and item.severity == "CRITICAL" for item in result["findings"])


def test_public_trust_is_critical():
    result = scan_role_trust_policy_detailed({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}]}, "role")
    assert any(item.control_id == "IAM-TRUST-001" for item in result["findings"])


if __name__ == "__main__":
    test_admin_policy_is_critical()
    test_read_only_list_policy_does_not_fail_only_for_resource_star()
    test_passrole_star_is_critical()
    test_public_trust_is_critical()
    print("All scanner tests passed.")
