# Connects one AWS account to Subimage: creates the read-only role that Subimage
# assumes, and tells Subimage to read the account. Subimage stores no access key.
#
# Run it with AWS credentials for the account, and with an API client that has the
# admin role.

terraform {
  required_version = ">= 1.11"

  required_providers {
    subimage = {
      source = "subimagesec/subimage"
      # The first version that can read AWS accounts.
      version = "0.1.0-beta.2"
    }
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

data "aws_caller_identity" "current" {}

data "subimage_credential_setup" "scan" {
  type = "aws.scan_role"
}

locals {
  setup = data.subimage_credential_setup.scan.values

  # Most tenants sign in to AWS as an AWS role.
  trust_aws_role = {
    Effect    = "Allow"
    Action    = "sts:AssumeRole"
    Principal = { AWS = lookup(local.setup, "trusted_principal", "") }
  }

  # A tenant that runs in Google Cloud signs in as a Google identity.
  trust_google_identity = {
    Effect    = "Allow"
    Action    = "sts:AssumeRoleWithWebIdentity"
    Principal = { Federated = "accounts.google.com" }
    Condition = {
      StringEquals = {
        "accounts.google.com:aud"  = lookup(local.setup, "google_audience", "")
        "accounts.google.com:oaud" = "sts.amazonaws.com"
      }
    }
  }
}

resource "aws_iam_role" "subimage" {
  # Subimage finds the role by this name.
  name = local.setup["role_name"]
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      for identity, statement in {
        trusted_principal = local.trust_aws_role
        google_audience   = local.trust_google_identity
      } : statement if contains(keys(local.setup), identity)
    ]
  })
}

resource "aws_iam_role_policy_attachment" "security_audit" {
  role       = aws_iam_role.subimage.name
  policy_arn = "arn:aws:iam::aws:policy/SecurityAudit"
}

# The same extra read actions as in Subimage's CloudFormation template.
resource "aws_iam_role_policy" "extra_reads" {
  name = "SubimageExtraReads"
  role = aws_iam_role.subimage.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "codebuild:BatchGetBuilds",
          "ecr:BatchCheckLayerAvailability",
          "ecr:BatchGetImage",
          "ecr:DescribePullThroughCacheRules",
          "ecr:GetAuthorizationToken",
          "ecr:GetDownloadUrlForLayer",
          "eks:DescribeIdentityProviderConfig",
          "eks:ListIdentityProviderConfigs",
          "glue:GetConnections",
          "inspector2:ListMembers",
          "ses:ListEmailIdentities",
          "sso:GetPermissionSet",
        ]
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = "ssm:GetParametersByPath"
        Resource = "arn:aws:ssm:*::parameter/aws/service/*"
      },
    ]
  })
}

resource "subimage_credential" "aws" {
  type = "aws.scan_role"
  name = "AWS account ${data.aws_caller_identity.current.account_id}"
  settings = {
    account_ids = [data.aws_caller_identity.current.account_id]
  }
}

# Waits until Subimage can assume the role. A new role can take a minute to work.
resource "subimage_credential_verification" "aws" {
  credential_id = subimage_credential.aws.id
  change_id     = subimage_credential.aws.change_id
  depends_on = [
    aws_iam_role_policy_attachment.security_audit,
    aws_iam_role_policy.extra_reads,
  ]
}

# Subimage reads the account at its next scheduled run.
resource "subimage_configuration" "aws" {
  type = "aws.accounts"
  settings = {
    account_ids = [data.aws_caller_identity.current.account_id]
  }
  credential_ids = {
    read = subimage_credential_verification.aws.credential_id
  }
}
