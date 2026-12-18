# The M2M access key the Descope integration tests authenticate with.
#
# This is managed by the official descope/descope provider. It is deliberately
# a NEW address, not descope_access_key.m2m: the old key's state was written by
# the jamescrowley321/descope fork (v1.1.4), whose schema stored
# custom_claims/custom_attributes as maps and carried role_names, key_tenants
# and user_id. descope/descope v1.4 types both custom_* attributes as JSON
# strings and has no state upgrader for this resource, so the old entry fails
# to decode under it ("unsupported type json.Delim sent as tftypes.String").
# Re-pointing the old address at the new provider (state replace-provider)
# therefore cannot plan.
#
# Rotation instead: this resource creates a fresh key, and the old address,
# now absent from configuration, is destroyed by the fork provider that wrote
# it (see the descope-fork provider in main.tf). github.tf and
# github_ci_secrets.tf push the new client_id/cleartext in the same apply.
resource "descope_access_key" "ci" {
  project_id  = var.project_id
  name        = "py-identity-model-m2m"
  description = "M2M access key for py-identity-model integration tests"
}
