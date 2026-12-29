terraform {
  cloud {
    organization = "jamescrowley321"

    workspaces {
      name = "py-identity-model-dev"
    }
  }

  required_version = ">= 1.5"

  required_providers {
    descope = {
      source  = "descope/descope"
      version = "~> 1.5"
    }
    github = {
      source  = "integrations/github"
      version = "~> 6.0"
    }
  }
}

# No provider-level project_id: descope/descope deprecates it, and every
# resource sets project_id itself. The management key comes from the
# DESCOPE_MANAGEMENT_KEY environment variable, as before.
provider "descope" {}

provider "github" {
  owner = "jamescrowley321"
}
