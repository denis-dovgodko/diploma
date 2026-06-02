include "root" {
  path = find_in_parent_folders("root.hcl")
}

terraform {
  source = "tfr://registry.terraform.io/kube-hetzner/kube-hetzner/hcloud?version=2.19.3"
}

locals {
  environment_vars = read_terragrunt_config(find_in_parent_folders("env.hcl"))
  region           = read_terragrunt_config(find_in_parent_folders("region.hcl"))
  environment      = local.environment_vars.locals.environment
}

inputs = {
    cluster_name = "diploma-demo"
    ssh_port = 22772
    network_ipv4_cidr = "10.0.0.0/8"
    network_region = local.region.locals.network_region
    ingress_controller = "none"

    ssh_private_key = file("~/.ssh/id_rsa")
    ssh_public_key  = file("~/.ssh/id_rsa.pub")

    # firewall_ssh_source = ["${dependency.wireguard.outputs.public_ip}"]
    # firewall_kube_api_source = ["${dependency.wireguard.outputs.public_ip}"]

    extra_firewall_rules = [
      {
        description = "HTTP"
        direction       = "in"
        protocol        = "tcp"
        port            = "443"
        source_ips      = ["0.0.0.0/0", "::/0"]
        destination_ips = []
      }
    ]

    control_plane_nodepools = [
    {
      name        = "control-plane-demo",
      server_type = "cx23",
      location    = local.region.locals.location
      labels      = ["env=demo"],
      taints      = [],
      count       = 2,
    #   backups = true
      },
    ]
    # agent_nodepools = [
    # {
    #   name        = "agent-small",
    #   server_type = "cpx31",
    #   location    = local.region.locals.location,
    #   labels      = []
    #   taints      = [],
    #   count       = 0
    #   },
    # ]
    load_balancer_type     = "lb11"
    load_balancer_location = local.region.locals.location
    autoscaler_nodepools = [
    {
      name        = "autoscaled-tiny"
      server_type = "cx23"
      location    = local.region.locals.location
      min_nodes   = 0
      max_nodes   = 3
      labels   = {
        "env": "demo"
      }
    },
    ]

    allow_scheduling_on_control_plane = false
    automatically_upgrade_k3s = true
    system_upgrade_use_drain = true
    automatically_upgrade_os = true
    initial_k3s_channel = "stable"

    # etcd_s3_backup = {
    #   etcd-s3-endpoint        = "fsn1.your-objectstorage.com"
    #   etcd-s3-access-key      = dependency.secrets_manager.outputs.secrets["s3_backups_access"]
    #   etcd-s3-secret-key      = dependency.secrets_manager.outputs.secrets["s3_backups_secret"]
    #   etcd-s3-bucket          = "acm-dev-k3s-backups"
    # }

    dns_servers = [
      "1.1.1.1",
      "8.8.8.8",
      "2606:4700:4700::1111",
    ]

    cni_plugin = "cilium"
}
