locals {
  account_vars = read_terragrunt_config(find_in_parent_folders("account.hcl"))
  region_vars = read_terragrunt_config(find_in_parent_folders("region.hcl"))
  environment_vars = read_terragrunt_config(find_in_parent_folders("env.hcl"))

  environment = local.environment_vars.locals.environment
  env = merge(
    local.environment_vars.locals,
    local.account_vars.locals,
    local.region_vars.locals,
  )
}

generate "provider_hetzner" {
  path      = "provider_hetzner.tf"
  if_exists = "overwrite_terragrunt"
  contents  = <<EOF
provider "hcloud" {
  alias  = "hetzner"
}
EOF
}

remote_state {
  backend = "s3"

  config = {
    encrypt = true
    bucket  = local.env.state_backend_name
    key            = "${path_relative_to_include()}/terraform.tfstate"
    region         = "eu-central-1"
    use_lockfile = true
  }

  generate = {
    path      = "backend.tf"
    if_exists = "overwrite_terragrunt"
  }
}

inputs = merge(
  local.region_vars.locals,
  local.environment_vars.locals,
)
