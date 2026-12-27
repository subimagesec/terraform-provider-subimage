data "subimage_credential_setup" "scan" {
  type = "aws.scan_role"
}

# The values of some types depend on a setting.
data "subimage_credential_setup" "reports" {
  type     = "aws.bucket_role"
  settings = { purpose = "bbot" }
}

# The trust policy of the role that Subimage assumes to read the reports. If your
# tenant signs in to AWS as a Google identity, the setup has google_audience instead
# of trusted_principal, and its uses describe the trust policy.
data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [data.subimage_credential_setup.reports.values["trusted_principal"]]
    }
    condition {
      test     = "StringEquals"
      variable = "sts:ExternalId"
      values   = [data.subimage_credential_setup.reports.values["external_id"]]
    }
  }
}
