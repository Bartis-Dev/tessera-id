terraform {
  required_providers {
    pocketid = { source = "Trozz/pocketid", version = "2.5.0" }
  }
}
provider "pocketid" {
  base_url  = var.base_url
  api_token = var.key
}
variable "key" { sensitive = true }
variable "base_url" { default = "http://localhost:8788" }

resource "pocketid_group" "team" {
  name          = "team"
  friendly_name = "Core Team"
}
resource "pocketid_user" "dave" {
  username       = "dave"
  email          = "dave@example.test"
  first_name     = "Dave"
  last_name      = "Example"
  display_name   = "David"
  email_verified = true
  groups         = [pocketid_group.team.id]
}
resource "pocketid_client" "app" {
  name                 = "My App"
  callback_urls        = ["https://app.example.test/callback", "https://app.example.test/cb2"]
  logout_callback_urls = ["https://app.example.test/logged-out"]
  allowed_user_groups  = [pocketid_group.team.id]
  pkce_enabled         = true
}
resource "pocketid_client" "public" {
  client_id     = "spa-client"
  name          = "SPA"
  callback_urls = ["http://localhost:5173/cb"]
  is_public     = true
}
resource "pocketid_one_time_access_token" "invite" {
  user_id = pocketid_user.dave.id
  ttl     = "1h"
}
output "app_client_id" { value = pocketid_client.app.id }
