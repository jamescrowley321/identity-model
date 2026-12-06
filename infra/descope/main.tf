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
      version = "~> 1.4"
    }
    # TRANSITIONAL — delete this entry, its provider block below, and its
    # .terraform.lock.hcl entry once the migration apply has run.
    #
    # The fork is kept only so Terraform can destroy the access key it wrote
    # (descope_access_key.m2m, still in state under
    # provider["registry.terraform.io/jamescrowley321/descope"]). The local
    # name differs so that every resource in this root binds to the official
    # provider; Terraform matches the orphaned state entry to this block by
    # its source address, not its local name.
    descope-fork = {
      source  = "jamescrowley321/descope"
      version = "1.1.4"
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

# TRANSITIONAL — see required_providers. The fork's descope_access_key has no
# project_id attribute; its delete call takes the project from here.
provider "descope-fork" {
  project_id = var.project_id
}

provider "github" {
  owner = "jamescrowley321"
}
