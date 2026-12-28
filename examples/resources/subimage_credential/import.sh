# Replace CREDENTIAL_ID with the ID of the credential. Terraform doesn't import the
# secret, and Subimage keeps it.
terraform import subimage_credential.github CREDENTIAL_ID
