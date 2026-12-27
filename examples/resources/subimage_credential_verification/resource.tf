# Subimage makes the external ID, so the credential comes before the role.
resource "subimage_credential" "secrets" {
  type = "aws.secrets_role"
  settings = {
    account_id = "123456789012"
  }
}

data "subimage_credential_setup" "secrets" {
  type = "aws.secrets_role"
}

# If your tenant signs in to AWS as a Google identity, the setup has google_audience
# instead of trusted_principal, and its uses describe the trust policy.
resource "aws_iam_role" "subimage_secrets" {
  name = data.subimage_credential_setup.secrets.values["role_name"]
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = data.subimage_credential_setup.secrets.values["trusted_principal"] }
      Condition = {
        StringEquals = { "sts:ExternalId" = subimage_credential.secrets.computed.external_id }
      }
    }]
  })
}

# Waits until Subimage can use the role. If only an outpost can reach the host of a
# credential, use depends_on in the same way for the configuration that has the
# outpost.
resource "subimage_credential_verification" "secrets" {
  credential_id = subimage_credential.secrets.id
  change_id     = subimage_credential.secrets.change_id
  depends_on    = [aws_iam_role.subimage_secrets]
}
