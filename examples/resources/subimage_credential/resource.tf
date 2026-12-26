# A role in your AWS account. It has no secret.
resource "subimage_credential" "aws" {
  type = "aws.scan_role"
  name = "Production accounts"
  settings = {
    account_ids = ["123456789012"]
  }
}

# A secret that Terraform sends to Subimage, and never stores. An ephemeral
# variable also stays out of a saved plan.
variable "github_token" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "subimage_credential" "github" {
  type      = "github.pat"
  name      = "Example organization"
  secret_wo = var.github_token

  # Raise this number to send a new token.
  secret_wo_version = 1

  settings = {
    selected_orgs = ["example"]
  }
}

# A type whose secret has several fields.
variable "datadog" {
  type = object({
    api_key = string
    app_key = string
  })
  sensitive = true
  ephemeral = true
}

resource "subimage_credential" "datadog" {
  type              = "datadog.app_key"
  secret_fields_wo  = var.datadog
  secret_wo_version = 1
}

# A secret that you keep in AWS Secrets Manager. Subimage reads it through the
# aws.secrets_role credential of your tenant, so that one must work first.
resource "subimage_credential" "secrets" {
  type = "aws.secrets_role"
  settings = {
    account_id = "123456789012"
  }
}

resource "subimage_credential" "okta" {
  type = "okta.api_key"
  secret_ref = {
    arn               = "arn:aws:secretsmanager:us-east-1:123456789012:secret:example-AbCdEf"
    via_credential_id = subimage_credential.secrets.id
  }
  settings = {
    org_id = "example"
  }
}
