resource "subimage_custom_rule" "public_s3_buckets" {
  id          = "public-s3-buckets"
  name        = "Public S3 buckets"
  description = "S3 buckets that anybody can read without signing in."
  tags        = ["aws", "public-exposure"]

  facts = [
    {
      id             = "public-s3-buckets-0"
      name           = "S3 bucket with anonymous access"
      description    = "Finds each bucket whose policy or ACL allows anonymous access."
      asset_label    = "AWSS3Bucket"
      asset_id_field = "id"

      # A bucket stays the same finding when its name or region changes.
      identity_fields = ["id"]
      display_field   = "name"

      cypher_query = <<-EOT
        MATCH (b:AWSS3Bucket)
        WHERE b.anonymous_access = true
        RETURN b.id AS id, b.name AS name, b.region AS region
        LIMIT 1000
      EOT

      cypher_visual_query = <<-EOT
        MATCH (b:AWSS3Bucket)
        WHERE b.anonymous_access = true
        RETURN b
        LIMIT 200
      EOT
    },
  ]

  references = [
    {
      title = "Blocking public access to your Amazon S3 storage"
      url   = "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"
    },
  ]
}
