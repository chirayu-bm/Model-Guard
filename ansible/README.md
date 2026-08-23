# Ansible Environment Bootstrapping

This directory contains Ansible automation designed to bootstrap the infrastructure required to deploy the Model Guard application.

## Overview: The Three Layers

Our cloud-native deployment utilizes three distinct technology layers, each with a specific responsibility:

1. **Ansible (Infrastructure/Environment)**: Manages the base virtual machines or bare-metal servers. It ensures the host operating system has all the prerequisites required to form a cluster (installing Docker, Kubernetes/k3s, and Helm). It does *not* deploy the application itself.
2. **Kubernetes (Orchestration)**: Manages the scheduling, lifecycle, networking, and scaling of the application containers across the nodes provisioned by Ansible.
3. **Helm (Application Deployment)**: Manages the specific release of the Model Guard application. It injects configuration, secrets, and handles the versioning of the Kubernetes resources (Deployments, Services).

## Why Ansible?

Ansible provides Infrastructure as Code (IaC) for our base environment. By using idempotent roles, we ensure that executing the playbook against a target node always results in the same desired state, without unnecessarily re-installing or modifying components that are already correct. This ensures the environment is reproducible.

## Inventory Structure

The inventory file (`inventory/hosts.ini`) organizes target servers into groups. The `[k8s_nodes]` group contains the servers that will be provisioned as Kubernetes nodes.

Example:
```ini
[k8s_nodes]
ubuntu-server-1 ansible_host=10.0.0.10 ansible_user=ubuntu
```

## Prerequisites

To run this playbook, you need:
- An Ansible Control Node (Linux/macOS) with Ansible installed, or a Docker container capable of running Ansible.
- SSH access to the target host(s) specified in the inventory.
- Target host(s) must be running Ubuntu/Debian (as the roles utilize `apt`).
- Sudo privileges on the target host(s).

## Execution Commands

### Syntax Check
To validate the playbook syntax before running:
```bash
ansible-playbook -i inventory/hosts.ini setup-k8s-env.yml --syntax-check
```

### Dry Run (Check Mode)
To see what changes would be made without actually applying them:
```bash
ansible-playbook -i inventory/hosts.ini setup-k8s-env.yml --check
```

### Full Execution
To bootstrap the target nodes:
```bash
ansible-playbook -i inventory/hosts.ini setup-k8s-env.yml
```
*(You may need to pass `--ask-become-pass` or `--private-key` depending on your SSH configuration).*

## Troubleshooting

- **Permission Denied**: Ensure you have SSH keys set up correctly and that the `ansible_user` has sudo access without a password, or pass `--ask-become-pass`.
- **Apt Lock Errors**: If the target server is booting up, `unattended-upgrades` might be running. Wait a few minutes and re-run the playbook (it is idempotent).
- **Cluster Not Ready**: The playbook waits up to 2 minutes for the k3s API to become responsive. If this fails, SSH into the node and check `systemctl status k3s`.
