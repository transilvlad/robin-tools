"""Exits with 1 and a message when a subnet for a Docker network is not usable.

Usage: check_docker_subnet.py SUBNET GATEWAY OWN_NETWORK

OWN_NETWORK may already hold the range: Compose replaces or keeps it.

The message goes to standard output. Ansible runs scripts over SSH with a
terminal, which has no separate standard error.
"""

import ipaddress
import json
import subprocess
import sys

ADVICE = (
    "Set robin_tools_docker_subnet and robin_tools_docker_gateway in"
    " group_vars/robin_tools.yml to a free private range and its first address,"
    " then run the playbook again."
)


def run(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def fail(message):
    print(message)
    sys.exit(1)


def find_problem(subnet_text, gateway_text, own_name, networks, routes):
    try:
        subnet = ipaddress.ip_network(subnet_text)
        gateway = ipaddress.ip_address(gateway_text)
    except ValueError as error:
        return f"The Docker network range is not valid: {error}."
    if gateway not in subnet:
        return f"The gateway {gateway} is not in the Docker network range {subnet}."

    def overlaps(text):
        try:
            other = ipaddress.ip_network(text, strict=False)
        except ValueError:
            return False
        return other.version == subnet.version and other.overlaps(subnet)

    bridges = set()
    for network in networks:
        options = network.get("Options") or {}
        bridges.add(options.get("com.docker.network.bridge.name") or f"br-{network['Id'][:12]}")
        if network["Name"] == own_name:
            continue
        for config in (network.get("IPAM") or {}).get("Config") or []:
            taken = config.get("Subnet", "")
            if overlaps(taken):
                return f"The range {subnet} overlaps {taken} of the Docker network {network['Name']}."

    for route in routes:
        target = route.get("dst", "default")
        # A wider route through a gateway, such as a VPN's 10.0.0.0/8, still works.
        wider = "gateway" in route and "/" in target and (
            ipaddress.ip_network(target, strict=False).prefixlen < subnet.prefixlen
        )
        if target != "default" and not wider and route.get("dev") not in bridges and overlaps(target):
            return f"The range {subnet} overlaps the host's route to {target} on {route.get('dev')}."
    return None


def main():
    subnet, gateway, own_name = sys.argv[1:]
    try:
        ids = run("docker", "network", "ls", "--quiet", "--no-trunc").split()
        networks = json.loads(run("docker", "network", "inspect", *ids)) if ids else []
        family = "-6" if ":" in subnet else "-4"
        routes = json.loads(run("ip", family, "-json", "route", "show") or "[]")
    except subprocess.CalledProcessError as error:
        fail(f"The networks of this host could not be read: {error.stderr.strip()}.")
    problem = find_problem(subnet, gateway, own_name, networks, routes)
    if problem:
        fail(f"{problem} {ADVICE}")


if __name__ == "__main__":
    main()
