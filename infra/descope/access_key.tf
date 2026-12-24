# The M2M access key the Descope integration tests authenticate with. github.tf
# and github_ci_secrets.tf push its client_id and cleartext to the CI secrets.
resource "descope_access_key" "ci" {
  project_id  = var.project_id
  name        = "py-identity-model-m2m"
  description = "M2M access key for py-identity-model integration tests"
}
