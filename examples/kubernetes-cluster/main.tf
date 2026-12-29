# Connects one self-managed Kubernetes cluster to Subimage through an outpost.
#
# The cluster's OIDC issuer must be public. To see it, run:
#   kubectl get --raw /.well-known/openid-configuration

terraform {
  required_version = ">= 1.11"

  required_providers {
    subimage = {
      source  = "subimagesec/subimage"
      version = "0.1.0-beta.1"
    }
    helm = {
      source  = "hashicorp/helm"
      version = "~> 3.0"
    }
  }
}

variable "cluster_name" {
  description = "Name of the cluster: lowercase letters, digits, and hyphens."
  type        = string
}

variable "oidc_issuer" {
  description = "Address of the cluster's OIDC issuer."
  type        = string
}

locals {
  # The identity trusts this service account, and the outpost runs as it.
  namespace       = "subimage-outpost"
  service_account = "subimage-outpost"
}

resource "subimage_outpost_identity" "this" {
  name    = var.cluster_name
  issuer  = var.oidc_issuer
  subject = "system:serviceaccount:${local.namespace}:${local.service_account}"
}

resource "helm_release" "outpost" {
  name       = "subimage-outpost"
  repository = "https://subimagesec.github.io/helm-charts/"
  chart      = "subimage-outpost"
  version    = "1.10.1"

  values = [yamlencode({
    outpost = {
      tenantId = subimage_outpost_identity.this.outpost_tenant_id
      name     = subimage_outpost_identity.this.name
      workloadIdentity = {
        clientId = subimage_outpost_identity.this.id
        audience = subimage_outpost_identity.this.audience
      }
    }
    # The chart creates this namespace.
    namespace      = { name = local.namespace }
    serviceAccount = { name = local.service_account }
  })]
}

resource "subimage_outpost" "this" {
  hostname = subimage_outpost_identity.this.outpost_hostname
  target = {
    kind = "self_managed_cluster"
    name = var.cluster_name
  }

  depends_on = [helm_release.outpost]
}

# Subimage reads the cluster at its next scheduled run.
resource "subimage_configuration" "this" {
  type = "kubernetes.self_managed"
  settings = {
    clusters = [{ name = var.cluster_name }]
  }
  target_outpost_ids = {
    (var.cluster_name) = subimage_outpost.this.id
  }
}
