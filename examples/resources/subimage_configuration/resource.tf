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
