resource "subimage_notification_settings" "main" {
  slack = {
    channels = ["#security-alerts"]
  }

  email = {
    recipients = ["security@example.com"]
  }

  stale_after_hours = 48
}
