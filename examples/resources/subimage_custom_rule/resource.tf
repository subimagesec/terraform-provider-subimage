# Illustrative inventory rule; tailor the query to your security requirements.
resource "subimage_custom_rule" "example" {
  id          = "example_s3_bucket_review"
  name        = "Review S3 buckets"
  description = "Flag S3 buckets for a manual configuration review."

  facts = [{
    id                  = "s3_bucket"
    name                = "S3 bucket"
    description         = "An S3 bucket requiring review."
    module              = "AWS"
    cypher_query        = "MATCH (bucket:S3Bucket) RETURN bucket.id AS id"
    cypher_visual_query = "MATCH (bucket:S3Bucket) RETURN bucket"
    asset_label         = "S3Bucket"
    asset_id_field      = "id"
  }]

  output_fields = [{ name = "id", type = "string" }]
  tags          = ["review"]
}
