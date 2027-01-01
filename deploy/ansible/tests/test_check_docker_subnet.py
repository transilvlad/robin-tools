"""Tests of files/check_docker_subnet.py. Run: python3 -m unittest discover deploy/ansible/tests"""

import contextlib
import importlib.util
import io
import json
import pathlib
import subprocess
import unittest
from unittest import mock

ANSIBLE_DIR = pathlib.Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "check_docker_subnet", ANSIBLE_DIR / "files" / "check_docker_subnet.py"
)
check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check)

SUBNET = "10.213.47.0/28"
GATEWAY = "10.213.47.1"
OWN = "robin-tools_default"


def network(name, subnet=None, network_id=None, bridge=None):
    return {
        "Name": name,
        "Id": network_id or (name.encode().hex() + "0" * 64)[:64],
        "Options": {"com.docker.network.bridge.name": bridge} if bridge else {},
        "IPAM": {"Config": [{"Subnet": subnet}] if subnet else []},
    }


def problem(networks=(), routes=(), subnet=SUBNET, gateway=GATEWAY):
    return check.find_problem(subnet, gateway, OWN, list(networks), list(routes))


class FindProblemTest(unittest.TestCase):
    def test_a_free_range_is_usable(self):
        networks = [
            network("bridge", "172.17.0.0/16", bridge="docker0"),
            network("host"),
            network("other_default", "10.213.48.0/28"),
            network("v6", "fd00::/64"),
        ]
        routes = [
            {"dst": "default", "gateway": "192.0.2.1", "dev": "eth0"},
            {"dst": "192.0.2.0/24", "dev": "eth0"},
            {"dst": "172.17.0.0/16", "dev": "docker0"},
        ]
        self.assertIsNone(problem(networks, routes))

    def test_the_range_and_gateway_must_be_valid(self):
        self.assertIn("not valid", problem(subnet="10.213.47.0/33"))
        self.assertIn("not valid", problem(subnet="10.213.47.5/28"))
        self.assertIn("not valid", problem(gateway="gateway"))
        self.assertIn("is not in", problem(gateway="10.213.48.1"))

    def test_the_range_of_another_docker_network_is_taken(self):
        for taken in ("10.213.47.0/28", "10.213.0.0/16", "10.213.47.8/30"):
            with self.subTest(taken=taken):
                found = problem([network("other_default", taken)])
                self.assertIn(f"overlaps {taken} of the Docker network other_default", found)

    def test_the_own_network_may_hold_the_range(self):
        own = network(OWN, SUBNET, network_id="abcdef012345" + "0" * 52)
        routes = [{"dst": SUBNET, "dev": "br-abcdef012345"}]
        self.assertIsNone(problem([own], routes))

    def test_a_route_of_the_host_into_the_range_is_taken(self):
        for route in (
            {"dst": "10.213.0.0/16", "dev": "eth1"},
            {"dst": "10.213.47.4", "gateway": "192.0.2.1", "dev": "eth0"},
            {"dst": "10.213.47.0/28", "gateway": "192.0.2.1", "dev": "wg0"},
            {"dst": "10.213.47.8/29", "gateway": "192.0.2.1", "dev": "wg0"},
        ):
            with self.subTest(route=route):
                found = problem(routes=[route])
                self.assertIn(f"overlaps the host's route to {route['dst']}", found)

    def test_a_wider_route_through_a_gateway_is_not_taken(self):
        routes = [{"dst": "10.0.0.0/8", "gateway": "192.0.2.1", "dev": "tun0"}]
        self.assertIsNone(problem(routes=routes))


class MainTest(unittest.TestCase):
    def run_main(self, networks, docker_fails=False):
        def run(*command):
            if command[:3] == ("docker", "network", "ls"):
                if docker_fails:
                    raise subprocess.CalledProcessError(1, command, stderr="no daemon\n")
                return "\n".join(item["Id"] for item in networks)
            if command[:3] == ("docker", "network", "inspect"):
                return json.dumps(networks)
            return "[]"

        stdout, stderr = io.StringIO(), io.StringIO()
        code = 0
        with mock.patch.object(check, "run", run), mock.patch.object(
            check.sys, "argv", ["check_docker_subnet.py", SUBNET, GATEWAY, OWN]
        ), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                check.main()
            except SystemExit as stop:
                code = stop.code
        return code, stdout.getvalue(), stderr.getvalue()

    def test_a_free_range_exits_with_0_and_says_nothing(self):
        self.assertEqual(self.run_main([network("bridge", "172.17.0.0/16")]), (0, "", ""))

    def test_a_problem_is_reported_on_standard_output(self):
        code, stdout, stderr = self.run_main([network("other_default", SUBNET)])
        self.assertEqual(code, 1)
        self.assertIn("overlaps 10.213.47.0/28 of the Docker network other_default", stdout)
        self.assertIn("robin_tools_docker_subnet", stdout)
        self.assertEqual(stderr, "")

    def test_networks_that_cannot_be_read_are_reported_on_standard_output(self):
        code, stdout, stderr = self.run_main([], docker_fails=True)
        self.assertEqual(code, 1)
        self.assertIn("could not be read: no daemon.", stdout)
        self.assertEqual(stderr, "")


class PlaybookTest(unittest.TestCase):
    def test_the_playbook_shows_the_output_of_the_check(self):
        playbook = (ANSIBLE_DIR / "site.yml").read_text(encoding="utf-8")
        start = playbook.index("Stop before anything changes when the range is taken")
        task = playbook[start : playbook.index("- name:", start)]
        self.assertIn("robin_tools_subnet_check.stdout", task)


if __name__ == "__main__":
    unittest.main()
