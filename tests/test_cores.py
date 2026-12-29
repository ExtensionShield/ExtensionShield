"""How many processor cores a scan may use (utils/cores.py)."""

import os

import pytest

from extension_shield.utils.cores import usable_cores

CGROUP = "sys/fs/cgroup/"
# The system's files, and the cores that may be used of the eight it reports.
SYSTEMS = {
    "no limits to read": ({}, 8),
    "version 2, no limit": ({"proc/self/cgroup": "0::/\n", CGROUP + "cpu.max": "max 100000\n"}, 8),
    "version 2, two cores": ({"proc/self/cgroup": "0::/\n", CGROUP + "cpu.max": "200000 100000\n"}, 2),
    "version 2, two and a half cores": ({"proc/self/cgroup": "0::/\n", CGROUP + "cpu.max": "250000 100000\n"}, 2),
    "version 2, half a core": ({"proc/self/cgroup": "0::/\n", CGROUP + "cpu.max": "50000 100000\n"}, 1),
    "version 2, more than there are": ({"proc/self/cgroup": "0::/\n", CGROUP + "cpu.max": "3200000 100000\n"}, 8),
    "version 2, the group around it is smaller": (
        {
            "proc/self/cgroup": "0::/plan/scan\n",
            CGROUP + "plan/scan/cpu.max": "600000 100000\n",
            CGROUP + "plan/cpu.max": "300000 100000\n",
        },
        3,
    ),
    "version 2, its own group is the top": (
        {"proc/self/cgroup": "0::/../plan/scan\n", CGROUP + "cpu.max": "400000 100000\n"}, 4,
    ),
    "version 1, three cores": (
        {
            "proc/self/cgroup": "5:memory:/box\n4:cpu,cpuacct:/box\n",
            CGROUP + "cpu/cpu.cfs_quota_us": "300000\n",
            CGROUP + "cpu/cpu.cfs_period_us": "100000\n",
        },
        3,
    ),
    "version 1, no limit": (
        {
            "proc/self/cgroup": "4:cpu,cpuacct:/box\n",
            CGROUP + "cpu/cpu.cfs_quota_us": "-1\n",
            CGROUP + "cpu/cpu.cfs_period_us": "100000\n",
        },
        8,
    ),
    "text that says nothing": ({"proc/self/cgroup": "nothing\n", CGROUP + "cpu.max": "\n"}, 8),
}


@pytest.fixture(name="eight_cores")
def _eight_cores(monkeypatch):
    monkeypatch.setattr(os, "sched_getaffinity", lambda _: set(range(8)), raising=False)


@pytest.mark.usefixtures("eight_cores")
@pytest.mark.parametrize("system", SYSTEMS)
def test_the_limits_of_a_container_count(tmp_path, system):
    files, cores = SYSTEMS[system]
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    assert usable_cores(tmp_path) == cores


def test_a_system_that_does_not_say_which_cores_reports_them_all(monkeypatch, tmp_path):
    monkeypatch.delattr(os, "sched_getaffinity", raising=False)
    monkeypatch.setattr(os, "cpu_count", lambda: 6)
    assert usable_cores(tmp_path) == 6
    monkeypatch.setattr(os, "cpu_count", lambda: None)
    assert usable_cores(tmp_path) == 1
