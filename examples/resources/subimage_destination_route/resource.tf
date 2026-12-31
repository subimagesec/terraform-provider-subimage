# Post the most urgent issues to a Slack channel.
resource "subimage_destination_route" "urgent" {
  name = "Urgent issues"

  slack = {
    channel      = "C0123456789"
    channel_name = "security-alerts"
  }

  filter = {
    conditions = [
      { field = "priority_score", operator = "gte", value = 80 },
      { field = "exposure", operator = "in", values = ["internet_exposed"] },
    ]
  }
}

# Create a Jira ticket for every issue.
resource "subimage_destination_route" "tickets" {
  name = "Security tickets"

  jira = {
    project_key = "SEC"
    issue_type  = "Bug"
  }
}
