---
page_title: "Import an existing setup"
subcategory: ""
description: |-
  Bring the identities, outposts, credentials, and configurations that you already have under Terraform, without changing them in Subimage.
---

# Import an existing setup

This guide shows you how to manage items that your tenant already has with this provider. It doesn't matter whether somebody made them in Subimage, with a script, or with another Terraform provider. The import only adds the items to your Terraform state. It doesn't change them in Subimage, and your clusters keep syncing.

## Before you begin

Before you import the items, do the following:

- Install Terraform 1.11 or later.
- Create a [Subimage API client](../index.md#sign-in) with the viewer role. The import needs no other role.
- Set the client's `SUBIMAGE_ENDPOINT`, `SUBIMAGE_CLIENT_ID`, and `SUBIMAGE_CLIENT_SECRET` environment variables. The command that lists your items reads them, and doesn't read your provider block.

## Stop managing the items with your old code

If no Terraform code manages the items, skip this section.

To stop managing the items with your old code, follow these steps:

1. Pause the pipeline that applies the old code.

1. Back up its state. The file can hold secrets, so keep it private:

   ```shell
   terraform state pull > backup.tfstate
   ```

1. In the old code, replace each resource that manages one of the items with a `removed` block. Keep the old provider's settings until you apply this change:

   ```terraform
   removed {
     from = example_outpost.clusters

     lifecycle {
       destroy = false
     }
   }
   ```

   Replace `example_outpost.clusters` with the resource's address. The block covers every instance of the resource, so the address has no `["key"]`.

   Leave the Helm release that runs an outpost in the code. If a module holds both, write a block for each resource, and not one for the module. If the release refers to a resource that you remove, such as for its client ID, write the value itself until you import the items.

1. Run `terraform plan`, and check that it destroys nothing.

1. Apply the change.

## Import the items

If your code has a module for the items, follow only the first four steps, and then go to [Import into a module](#import-into-a-module).

To import the items, follow these steps:

1. In the code for the items, add the provider:

   ```terraform
   terraform {
     required_version = ">= 1.11"

     required_providers {
       subimage = {
         source  = "subimagesec/subimage"
         version = "VERSION"
       }
     }
   }
   ```

   Replace `VERSION` with the provider's exact version, such as `0.1.0-beta.2`.

1. To install the provider, run `terraform init`.

1. To write an `import` block for each item in your tenant, run the provider's `import-blocks` command. The command only reads from Subimage:

   ```shell
   .terraform/providers/registry.terraform.io/subimagesec/subimage/*/*/terraform-provider-subimage_v* \
     import-blocks > imports.tf
   ```

1. Open `imports.tf`, and delete the blocks of the items that Terraform shouldn't manage. The end of the file names what the command left out, such as configurations of a type that the provider can't manage.

1. To let Terraform write the code, run the following command. The `subimage.tf` file must not exist:

   ```shell
   terraform plan -generate-config-out=subimage.tf -out=tfplan
   ```

   Terraform warns that this option is experimental. The next steps check the result.

1. Check that the plan has `0 to add, 0 to change, 0 to destroy`.

1. Apply the plan:

   ```shell
   terraform apply tfplan
   ```

1. Run `terraform plan` again, and check that it shows no changes.

1. Delete `imports.tf`.

Terraform can't read the secret of a credential, so the generated code has none. The credential keeps the secret that it has. To send a new secret, see the [`subimage_credential`](../resources/credential.md) resource.

## Replace the copied IDs with references

The generated code has the ID of each item. With references instead, Terraform knows the order in which to change the items. The following example shows the two arguments to change for a cluster and an identity that are both named `prod`:

```terraform
resource "subimage_outpost" "prod" {
  hostname = subimage_outpost_identity.prod.outpost_hostname
  # Keep the other arguments.
}

resource "subimage_configuration" "kubernetes_self_managed" {
  target_outpost_ids = {
    prod = subimage_outpost.prod.id
    # Change the other clusters in the same way.
  }
  # Keep the other arguments.
}
```

To rename a resource, add a [`moved` block](https://developer.hashicorp.com/terraform/language/block/moved), because Terraform otherwise deletes the item and creates it again.

After each edit, run `terraform plan`, and check that it shows no changes. Don't apply a plan that replaces an item. A replaced identity gets a new client ID, so its outpost can't connect again after a restart.

After the import, a change to the code changes Subimage. The pipeline that applies it needs an API client with a higher role. For more information, see [Choose a role](../index.md#choose-a-role).

## Import into a module

Terraform can't generate the code of a module, so you write that code yourself. After the first four steps of [Import the items](#import-the-items), follow these steps instead of the others:

1. Write the module.

1. In `imports.tf`, change each address to the one in the module:

   ```terraform
   import {
     to = module.cluster["prod"].subimage_outpost.this
     id = "OUTPOST_ID"
   }
   ```

   In place of `OUTPOST_ID`, keep the ID that the `import-blocks` command wrote.

1. Run `terraform plan` without `-generate-config-out`. If the plan changes or replaces an item, correct the module until it doesn't.

1. Apply the plan.

1. Delete `imports.tf`.

## Decide how many configurations to have

One configuration can read all your clusters, or each cluster can have its own configuration. The following table compares the two:

| | One shared configuration | One configuration for each cluster |
|---|---|---|
| Add a cluster | One apply | One apply |
| Remove a cluster | Two applies: first remove the cluster from the configuration, and then remove its outpost | One apply |
| Clusters in separate Terraform states | Possible, but the state with the configuration needs the outpost IDs from the other states | Possible |
| Syncs | One job reads all clusters | Each cluster has its own job, and the jobs start at the same time |

### Remove a cluster from a shared configuration

Subimage doesn't delete an outpost while a configuration uses it, so apply twice. For example, to remove the `staging` cluster, follow these steps:

1. Leave the cluster out of the configuration's `settings` and `target_outpost_ids`, but keep its outpost. If one list makes both the outposts and the configuration, use a shorter list for the configuration:

   ```terraform
   locals {
     clusters      = toset(["prod", "staging"])
     read_clusters = setsubtract(local.clusters, ["staging"])
   }

   resource "subimage_configuration" "clusters" {
     type = "kubernetes.self_managed"
     settings = {
       clusters = [for name in local.read_clusters : { name = name }]
     }
     target_outpost_ids = {
       for name in local.read_clusters : name => subimage_outpost.cluster[name].id
     }
   }
   ```

1. Apply the change.

1. Remove the cluster from `local.clusters`, and apply again.

The next run of the configuration deletes the cluster's data, unless another configuration reads the cluster.

### Give each cluster its own configuration

To replace a shared configuration, apply twice. If you do both steps in a single apply, a cluster can be in no configuration for a moment, and a run that ends then deletes the cluster's data.

To give each cluster its own configuration, follow these steps:

1. Add a `subimage_configuration` for each cluster, and leave the shared one as it is.

1. Apply the change. Terraform warns that the shared configuration still reads the clusters.

1. In Subimage, check that each new configuration is ready.

1. Remove the shared configuration from the code, and apply.

To move only some of the clusters, remove those from the shared configuration's `settings` and `target_outpost_ids` in the last step, instead of the whole configuration.
