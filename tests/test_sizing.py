"""Sizing a host by what it needs (src/deployment/sizing.py). Run from the repository root: python -m pytest tests"""


def test_a_host_that_states_its_needs_is_sized_to_them():
    """vcpus / ram_gb / disk_gb replace the flavor: GCP takes the smallest machine type that covers them,
    OpenStack the smallest flavor covering all three."""
    from types import SimpleNamespace as F

    import pytest

    from src.abstractions.network import Host
    from src.deployment.sizing import gcp_machine_type, is_sized, pick_flavor

    assert not is_sized(Host(name="h", vm_type="ubuntu_base_running"))
    box = Host(name="defender", vm_type="ubuntu_base_running", vcpus=4, ram_gb=12, disk_gb=80)
    assert is_sized(box)
    assert gcp_machine_type(box.vcpus, box.ram_gb) == "e2-standard-4"
    assert gcp_machine_type(2, 8) == "e2-standard-2" and gcp_machine_type(None, None) == "e2-small"
    with pytest.raises(RuntimeError):
        gcp_machine_type(64, 8)

    flavors = [F(name="small", vcpus=1, ram=2048, disk=20), F(name="big-ram", vcpus=4, ram=16384, disk=40),
               F(name="big", vcpus=4, ram=16384, disk=100), F(name="huge", vcpus=8, ram=32768, disk=160)]
    assert pick_flavor(flavors, 4, 12, 80).name == "big"       # big-ram has the RAM but not the disk
    assert pick_flavor(flavors, 1, 1, None).name == "small"
    with pytest.raises(RuntimeError):
        pick_flavor(flavors, 4, 12, 500)


_SIZED = {"vcpus": 4, "ram_gb": 16, "disk_gb": 80}


def test_gcp_builds_a_sized_host_and_leaves_the_others_alone(monkeypatch):
    from types import SimpleNamespace as F

    import pytest

    compute = pytest.importorskip("google.cloud.compute_v1", reason="needs the gcp extra")
    from src.abstractions.network import Host
    from src.deployment.backends.gcp_backend import GCPBackend

    backend = object.__new__(GCPBackend)
    backend._compute, backend._zone = compute, "z"
    backend._gcp = F(ssh_user="root", machine_type_map={"m1.small": "e2-small"}, default_machine_type="e2-standard-2")
    monkeypatch.setattr(GCPBackend, "_source_image_url", lambda self, vm_type: vm_type)
    monkeypatch.setattr(GCPBackend, "_public_key", lambda self: "key")
    monkeypatch.setattr(GCPBackend, "_subnet_url", lambda self, name: name)

    def build(**needs):
        host = Host(name="h", vm_type="ubuntu_base", **needs)
        vm = backend._build_instance(name="h", host_name="h", vm_type=host.vm_type, flavor=host.flavor, subnet_name="s",
                                     subnet_tag="t", fixed_ip="10.0.0.5", external=False, host=host)
        return vm.machine_type.rsplit("/", 1)[-1], vm.disks[0].initialize_params.disk_size_gb

    assert build(**_SIZED) == ("e2-standard-4", 80)
    assert build(disk_gb=80) == ("e2-small", 80)      # only the disk is stated: the flavor still picks the machine
    assert build() == ("e2-small", 0)                 # 0: unset, so the disk is created at image size


def test_openstack_picks_a_flavor_for_a_sized_host_and_leaves_the_others_alone():
    from types import SimpleNamespace as F

    import pytest

    from src.abstractions.network import Host
    from src.deployment.host_deployer import HostDeployer

    flavors = [F(name="m1.small", vcpus=1, ram=2048, disk=20), F(name="m2.huge", vcpus=8, ram=32768, disk=160)]
    deployer = object.__new__(HostDeployer)
    deployer._conn = F(compute=F(flavors=lambda: iter(flavors),
                                 find_flavor=lambda name: next((f for f in flavors if f.name == name), None)))
    assert deployer._flavor_of(Host(name="h", vm_type="v", **_SIZED)).name == "m2.huge"
    assert deployer._flavor_of(Host(name="h", vm_type="v")).name == "m1.small"
    with pytest.raises(RuntimeError, match="not found"):
        deployer._flavor_of(Host(name="h", vm_type="v", flavor="missing"))
