---
page_title: "Import an existing setup"
subcategory: ""
description: |-
  Bring the identities, outposts, credentials, and configurations that you already have under Terraform, without changing them in Subimage.
---

# Import an existing setup

Use this guide when your tenant already has items that you want to manage with this provider. It doesn't matter whether somebody made them in Subimage, with a script, or with another Terraform provider. The import only adds them to your Terraform state. It doesn't change them in Subimage, and your clusters keep syncing.

## Before you begin

- Install Terraform 1.11 or later.
- Create a [Subimage API client](../index.md#sign-in) with the viewer role. The import needs no other role.
- Set the client's `SUBIMAGE_ENDPOINT`, `SUBIMAGE_CLIENT_ID`, and `SUBIMAGE_CLIENT_SECRET` environment variables. The command that lists your items reads them, and doesn't read your provider block.

## Stop managing the items with your old code

If no Terraform code manages the items yet, skip this section.

1. Pause the pipeline that applies the old code.

1. Back up its state. The file can hold secrets, so keep it private:

   ```shell
   terraform state pull > backup.tfstate
   ```

1. In the old code, replace each resource that manages one of the items with a `removed` block. Keep the old provider's settings until you have applied this change:

   ```terraform
   removed {
     from = example_outpost.clusters

     lifecycle {
       destroy = false
     }
   }
   ```

   Replace `example_outpost.clusters` with the resource's address. The block covers every instance of the resource, so the address has no `["key"]`.

   Leave the Helm release that runs an outpost in the code. If a module holds both, write a block for each resource, and not one for the module. If the release refers to a resource that you remove, such as for its client ID, write the value itself until you have imported the items.

1. Run `terraform plan`. Check that it destroys nothing, and then apply it.

## Import the items

1. In the code that will manage the items, add the provider, and run `terraform init`:

   ```terraform
   terraform {
     required_version = ">= 1.11"

     required_providers {
       subimage = {
         source = "subimagesec/subimage"
       }
     }
   }
   ```

1. Write an `import` block for each item in your tenant. The provider that `terraform init` installed has a command for this, which only reads from Subimage:

   ```shell
   .terraform/providers/registry.terraform.io/subimagesec/subimage/*/*/terraform-provider-subimage_v* import-blocks > imports.tf
   ```

1. Open `imports.tf`, and delete the blocks of the items that Terraform shouldn't manage. The end of the file names what the command left out, such as configurations of a type that the provider doesn't support yet.

1. Let Terraform write the code. The file `subimage.tf` must not exist yet:

   ```shell
   terraform plan -generate-config-out=subimage.tf -out=tfplan
   ```

1. Check that the plan has `0 to add, 0 to change, 0 to destroy`, and then apply it:

   ```shell
   terraform apply tfplan
   ```

1. Run `terraform plan` again. It shows no changes.

1. Delete `imports.tf`.

Terraform can't read the secret of a credential, so the generated code has none. The credential keeps the secret that it has. To send a new one, see [`subimage_credential`](../resources/credential.md).

## Replace the copied IDs with references

The generated code has the ID of each item. With references instead, Terraform knows the order in which to change the items. For a cluster and an identity that are both named `prod`, change these two arguments:

```terraform
resource "subimage_outpost" "prod" {
  hostname = subimage_outpost_identity.prod.outpost_hostname
  # ...
}

resource "subimage_configuration" "kubernetes_self_managed" {
  target_outpost_ids = {
    prod = subimage_outpost.prod.id
    # ...
  }
  # ...
}
```

Leave the other arguments as Terraform wrote them. To rename a resource, add a [`moved` block](https://developer.hashicorp.com/terraform/language/block/moved), because Terraform otherwise deletes the item and creates it again.

After each edit, run `terraform plan`, and check that it shows no changes. Don't apply a plan that replaces an item. A replaced identity gets a new client ID, so its outpost can't connect again after a restart.

From here on, a change to the code changes Subimage, so [give the pipeline that applies it a client with the role that it needs](../index.md#choose-a-role).

## Import into a module

Terraform can't generate the code of a module. If you have a module for each cluster, write the module first. In `imports.tf`, change each address to the one in the module:

```terraform
import {
  to = module.cluster["prod"].subimage_outpost.this
  id = "outpost_example"
}
```

Then run `terraform plan` without `-generate-config-out`. If the plan changes or replaces an item, correct the module until it doesn't.

## Decide how many configurations to have

One configuration can read all your clusters, or each cluster can have its own:

| | One shared configuration | One configuration for each cluster |
|---|---|---|
| Add a cluster | One apply | One apply |
| Remove a cluster | Two applies: first remove the cluster from the configuration, and then remove its outpost | One apply |
| Clusters in separate Terraform states | Possible, but the state with the configuration needs the outpost IDs from the other states | Possible |
| Syncs | One job reads all clusters | Each cluster has its own job, and the jobs start at the same time |

### Give each cluster its own configuration

To replace a shared configuration, apply twice. If you do both steps in a single apply, a cluster can be in no configuration for a moment, and a run that ends then deletes the cluster's data.

1. Add a `subimage_configuration` for each cluster, and leave the shared one as it is. Apply. Terraform warns that the shared configuration still reads the clusters.

1. In Subimage, check that each new configuration is ready.

1. Remove the shared configuration from the code, and apply.

To move only some of the clusters, remove those from the shared configuration's `settings` and `target_outpost_ids` in the last step, instead of the whole configuration.
