# Reads AWS accounts through a role that is already in each of them. For an example
# that also creates the role, see examples/aws-account in the provider's repository.
locals {
  accounts = ["111111111111", "222222222222"]
}

resource "subimage_credential" "accounts" {
  type     = "aws.scan_role"
  settings = { account_ids = local.accounts }
}

resource "subimage_credential_verification" "accounts" {
  credential_id = subimage_credential.accounts.id
  change_id     = subimage_credential.accounts.change_id
}

resource "subimage_configuration" "accounts" {
  type           = "aws.accounts"
  settings       = { account_ids = local.accounts }
  credential_ids = { read = subimage_credential_verification.accounts.credential_id }
}

# Reads every active account of an AWS organization, including accounts that join
# later. The role must be in each account, and in the management account.
resource "subimage_credential" "organization" {
  type     = "aws.scan_role"
  settings = { management_account_ids = ["333333333333"] }
}

resource "subimage_credential_verification" "organization" {
  credential_id = subimage_credential.organization.id
  change_id     = subimage_credential.organization.change_id
}

resource "subimage_configuration" "organization" {
  type           = "aws.accounts"
  settings       = { scan_all_active_organization_accounts = true }
  credential_ids = { read = subimage_credential_verification.organization.credential_id }
}

# Reads Kubernetes clusters, each through the outpost that runs in it.
variable "outpost_ids" {
  description = "ID of the outpost in each cluster, by the cluster's name."
  type        = map(string)
  default = {
    example-production = "outpost_example1"
    example-staging    = "outpost_example2"
  }
}

resource "subimage_configuration" "clusters" {
  type = "kubernetes.self_managed"

  settings = {
    clusters = [for name in keys(var.outpost_ids) : { name = name }]
  }

  target_outpost_ids = var.outpost_ids
}

# To move a cluster to another configuration, apply twice:
#
# 1. Add the cluster and its outpost to the new configuration, and apply.
#    Terraform warns that the old configuration still reads the cluster.
# 2. Remove the cluster and its outpost from the old configuration, and apply.
#
# In a single apply, the cluster can be in neither configuration for a moment. A
# run that ends then deletes the cluster's data.
