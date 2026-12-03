#!/usr/bin/env python3
"""Build, measure, validate, and package a dual-TEE CoCo PodVM."""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml


ROOT = Path(__file__).resolve().parent
DEFAULT_CONFIG = ROOT / "versions.yaml"
DEFAULT_PROFILES = ROOT / "config" / "launch-profiles.yaml"
HEX40 = re.compile(r"^[0-9a-f]{40}$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
HEX384 = re.compile(r"^[0-9a-f]{96}$")
PROFILE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
SMBIOS_PROCESSOR_ID = re.compile(r"^[0-9a-f]{16}$")
MEMORY_SIZE = re.compile(r"^[1-9][0-9]*[MG]$")
GUEST_FEATURES = re.compile(r"^0x[0-9a-f]+$")
SNP_VCPU_TYPES = {
    "EPYC",
    "EPYC-v1",
    "EPYC-v2",
    "EPYC-IBPB",
    "EPYC-v3",
    "EPYC-v4",
    "EPYC-Rome",
    "EPYC-Rome-v1",
    "EPYC-Rome-v2",
    "EPYC-Rome-v3",
    "EPYC-Milan",
    "EPYC-Milan-v1",
    "EPYC-Milan-v2",
    "EPYC-Genoa",
    "EPYC-Genoa-v1",
    "EPYC-Turin",
}
REQUIRED_GUEST_FILES = (
    "usr/local/bin/kata-agent",
    "usr/local/bin/attestation-agent",
    "usr/local/bin/confidential-data-hub",
    "usr/local/bin/api-server-rest",
    "usr/local/bin/podvm-model-mount",
)
TIME_ASSETS = (
    "etc/chrony/chrony.conf",
    "etc/chrony/nts-bootstrap-ubuntu.crt",
    "etc/chrony/bootstrap-source.json",
    "usr/local/bin/podvm-time-sync",
)
TIME_BINARIES = ("usr/sbin/chronyd", "usr/bin/chronyc", "usr/bin/install", "usr/bin/sleep")


class PodVMError(RuntimeError):
    pass


def log(message: str) -> None:
    print(f"podvm: {message}", file=sys.stderr, flush=True)


def variant_of(args: argparse.Namespace) -> str:
    return getattr(args, "variant", "cpu")


def profile_variant(profile: dict[str, Any]) -> str:
    return "nvidia" if "gpu" in profile else "cpu"


def has_tdx_measurement(profile: dict[str, Any]) -> bool:
    # Only the Kata launch model matches real quotes.
    return profile_variant(profile) == "cpu" or "launch" in profile.get("tdx_topology", {})


def tdx_processors(profiles: dict[str, Any], profile_id: str) -> list[str]:
    """A profile's host CPUs: its tdx_processors, or every declared one."""
    return sorted(profiles["profiles"][profile_id].get("tdx_processors", profiles["tdx"]["processors"]))


def profile_variants(profiles: dict[str, Any]) -> set[str]:
    return {profile_variant(profile) for profile in profiles["profiles"].values()}


def select_profiles(profiles: dict[str, Any], variant: str) -> dict[str, Any]:
    selected = {name: profile for name, profile in profiles["profiles"].items()
                if profile_variant(profile) == variant}
    if not selected:
        raise PodVMError(f"no launch profiles configured for variant {variant}")
    return {**profiles, "profiles": selected}


def profile_fingerprint(profiles: dict[str, Any], variant: str) -> str:
    selected = select_profiles(profiles, variant)
    return hashlib.sha256(json.dumps(selected, sort_keys=True).encode()).hexdigest()


def configure_variant_paths(args: argparse.Namespace) -> None:
    variant = variant_of(args)
    if args.profiles is None:
        args.profiles = DEFAULT_PROFILES
    if getattr(args, "command", None) == "validate":
        args.validate_staging = args.staging_dir is not None or args.dist_dir is None
        args.validate_dist = args.dist_dir is not None or args.staging_dir is None
    defaults = {
        "work_dir": ROOT / ".work" / ("build-nvidia" if variant == "nvidia" else "build"),
        "staging_dir": ROOT / "build" / ("staging-nvidia" if variant == "nvidia" else "staging"),
        "raw_measurements": ROOT / "build" / ("measurements-nvidia.raw.json" if variant == "nvidia" else "measurements.raw.json"),
        "dist_dir": (ROOT / "build" / "packages" / variant
                     if getattr(args, "command", None) in ("package", "all") else ROOT / "dist"),
    }
    for name, default in defaults.items():
        if hasattr(args, name) and getattr(args, name) is None:
            setattr(args, name, default)


class ConfigurationLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects duplicate and non-string mapping keys."""


def configuration_mapping(loader: ConfigurationLoader, node: yaml.MappingNode) -> dict[str, Any]:
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node)
        if not isinstance(key, str) or key in mapping:
            raise yaml.constructor.ConstructorError(
                None, None, f"invalid or duplicate configuration key: {key!r}", key_node.start_mark
            )
        mapping[key] = loader.construct_object(value_node)
    return mapping


ConfigurationLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, configuration_mapping
)


def load_yaml(path: Path) -> dict[str, Any]:
    try:
        value = yaml.load(path.read_text(), Loader=ConfigurationLoader)
    except (OSError, yaml.YAMLError) as exc:
        raise PodVMError(f"cannot read {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise PodVMError(f"{path} must contain a configuration mapping")
    return value


def load_json(path: Path) -> dict[str, Any]:
    def unique_mapping(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        mapping = {}
        for key, value in pairs:
            if key in mapping:
                raise ValueError(f"duplicate JSON key: {key!r}")
            mapping[key] = value
        return mapping

    try:
        value = json.loads(path.read_text(), object_pairs_hook=unique_mapping)
    except (OSError, ValueError) as exc:
        raise PodVMError(f"cannot read {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise PodVMError(f"{path} must contain a JSON object")
    return value


def dump_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def require_tool(name: str) -> str:
    found = shutil.which(name)
    if not found:
        raise PodVMError(f"required command is unavailable: {name}")
    return found


def run(
    command: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    capture: bool = False,
) -> subprocess.CompletedProcess[str]:
    log("+ " + " ".join(command))
    merged = os.environ.copy()
    if env:
        merged.update(env)
    try:
        return subprocess.run(
            command,
            cwd=cwd,
            env=merged,
            check=True,
            text=True,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
        )
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip()
        raise PodVMError(
            f"command failed ({exc.returncode}): {' '.join(command)}"
            + (f"\n{detail}" if detail else "")
        ) from exc


def capture(command: list[str], *, cwd: Path | None = None) -> str:
    return run(command, cwd=cwd, capture=True).stdout.strip()


def safe_clean(path: Path, allowed_root: Path) -> None:
    resolved = path.resolve()
    root = allowed_root.resolve()
    if resolved == root or root not in resolved.parents:
        raise PodVMError(f"refusing to remove unsafe path: {resolved}")
    if resolved.exists():
        shutil.rmtree(resolved)
    resolved.mkdir(parents=True)


def validate_lock(config: dict[str, Any]) -> None:
    if set(config) != {"platform", "build_inputs", "sources", "oci"}:
        raise PodVMError("versions.yaml has an invalid top-level shape")
    platform = config.get("platform", {})
    if (platform.get("architecture"), platform.get("distribution"), platform.get("release")) != (
        "x86_64",
        "ubuntu",
        "24.04",
    ):
        raise PodVMError("only the locked Ubuntu 24.04 x86_64 platform is supported")
    build_inputs = config.get("build_inputs", {})
    if not re.fullmatch(r"rust@sha256:[0-9a-f]{64}", build_inputs.get("rust_container", "")):
        raise PodVMError("Rust measurement builder must be locked by digest")
    if not re.fullmatch(r"rust@sha256:[0-9a-f]{64}", build_inputs.get("agent_rust_container", "")):
        raise PodVMError("Rust agent builder must be locked by digest")
    if not re.fullmatch(r"[0-9a-f]{64}", build_inputs.get("go_sha256", "")):
        raise PodVMError("Go toolchain must be locked by SHA-256")
    if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", build_inputs.get("agent_debian_snapshot", "")):
        raise PodVMError("agent builder requires a dated Debian snapshot")
    if build_inputs.get("ubuntu_container") != (
        "ubuntu@sha256:0d39fcc8335d6d74d5502f6df2d30119ff4790ebbb60b364818d5112d9e3e932"
    ):
        raise PodVMError("the CAA v0.22.0 Ubuntu builder image digest is not locked")
    for name, source in config.get("sources", {}).items():
        revision = source.get("revision", "")
        if not HEX40.fullmatch(revision):
            raise PodVMError(f"sources.{name}.revision must be a full lowercase commit SHA")
        if not str(source.get("repository", "")).startswith("https://github.com/"):
            raise PodVMError(f"sources.{name}.repository must be an HTTPS GitHub URL")
    for name in ("tdx_measure", "sev_snp_measure"):
        artifact = config.get("sources", {}).get(name, {}).get("artifact", {})
        if not str(artifact.get("url", "")).startswith("https://"):
            raise PodVMError(f"sources.{name}.artifact.url must be an HTTPS URL")
        if not re.fullmatch(r"[0-9a-f]{64}", artifact.get("sha256", "")):
            raise PodVMError(f"sources.{name}.artifact.sha256 must be a SHA-256 digest")
    required_oci = {
        "kata_agent",
        "attestation_agent_tdx",
        "attestation_agent_snp",
        "confidential_data_hub",
        "api_server_rest",
        "ovmf_tdx",
        "ovmf_snp",
        "pause",
        "kernel", "runtime", "qemu", "nvidia_kernel", "nvidia_rootfs",
    }
    if set(config.get("oci", {})) != required_oci:
        raise PodVMError("versions.yaml OCI input set is incomplete or contains unknown inputs")
    kata_revision = config["sources"]["kata_containers"]["revision"]
    if any(config["oci"][name].get("source_revision") != kata_revision
           for name in ("nvidia_kernel", "nvidia_rootfs")):
        raise PodVMError("NVIDIA kernel and rootfs must match the pinned Kata source revision")
    for name, item in config["oci"].items():
        provenance = item.get("provenance", "required")
        allowed_exception = (name == "runtime" and provenance == "digest-only-smoke") or (
            name == "nvidia_rootfs" and provenance == "digest-and-payload")
        if provenance != "required" and not allowed_exception:
            raise PodVMError(f"oci.{name} cannot bypass upstream attestation verification")
        if name == "nvidia_rootfs" and any(not re.fullmatch(r"[0-9a-f]{64}", item.get(key, ""))
                                             for key in ("payload_sha256", "version_sha256")):
            raise PodVMError("NVIDIA rootfs payload and version checksums must be locked")
        if name != "pause" and not (item.get("source_repository") and item.get("source_revision")):
            raise PodVMError(f"oci.{name} requires upstream source provenance metadata")
        if not DIGEST.fullmatch(item.get("digest", "")):
            raise PodVMError(f"oci.{name}.digest must be a sha256 digest")
        if not item.get("repository") or not item.get("tag"):
            raise PodVMError(f"oci.{name} requires repository and tag")
        source_revision = item.get("source_revision")
        if source_revision is not None and not HEX40.fullmatch(source_revision):
            raise PodVMError(f"oci.{name}.source_revision must be a full commit SHA")


def require_exact_keys(value: Any, expected: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != expected:
        raise PodVMError(f"{label} must contain exactly {sorted(expected)}")
    return value


def require_string_list(value: Any, label: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise PodVMError(f"{label} must be a list of non-empty strings")
    return value


def validate_profile_dimensions(profile_id: str, profile: dict[str, Any], label: str) -> None:
    if not isinstance(profile_id, str) or not PROFILE_ID.fullmatch(profile_id):
        raise PodVMError(f"{label} profile ID is invalid: {profile_id!r}")
    cpus = profile.get("cpus")
    if not isinstance(cpus, int) or isinstance(cpus, bool) or cpus < 1:
        raise PodVMError(f"{label}.{profile_id}.cpus must be a positive integer")
    memory = profile.get("memory")
    if not isinstance(memory, str) or not MEMORY_SIZE.fullmatch(memory):
        raise PodVMError(f"{label}.{profile_id}.memory must use a canonical M or G size")


def validate_profiles(profiles: dict[str, Any]) -> None:
    require_exact_keys(profiles, {"tdx", "sev", "profiles"}, "launch profiles")
    tdx = require_exact_keys(
        profiles["tdx"],
        {"acpi_distribution", "qemu_source_version", "processors", "kata_launch", "qemu"},
        "tdx",
    )
    processors = tdx["processors"]
    if not isinstance(processors, dict) or not processors:
        raise PodVMError("tdx.processors must declare at least one host CPU")
    for name, processor_id in processors.items():
        if not isinstance(name, str) or not PROFILE_ID.fullmatch(name):
            raise PodVMError(f"tdx.processors has an invalid name: {name!r}")
        if not isinstance(processor_id, str) or not SMBIOS_PROCESSOR_ID.fullmatch(processor_id):
            raise PodVMError(f"tdx.processors.{name} must be 8 lower-case hex bytes (CPUID.1 EAX, EDX)")
    if len(set(processors.values())) != len(processors):
        raise PodVMError("tdx.processors declares the same processor ID twice")
    kata = require_exact_keys(
        tdx["kata_launch"],
        {"machine", "smp", "globals", "objects", "numa", "netdevs", "devices"},
        "tdx.kata_launch",
    )
    for name in ("globals", "objects", "numa"):
        require_string_list(kata[name], f"tdx.kata_launch.{name}")
    validate_tdx_launch_shape(kata, "tdx.kata_launch")
    tdx_qemu = require_exact_keys(
        tdx["qemu"],
        {
            "measurement_machine",
            "runtime_machine",
            "cpu",
            "accel",
            "measurement_objects",
            "runtime_objects",
            "netdevs",
            "measurement_netdevs",
            "measurement_devices",
            "runtime_devices",
        },
        "tdx.qemu",
    )
    for name in ("measurement_machine", "runtime_machine", "cpu", "accel"):
        if not isinstance(tdx_qemu[name], str) or not tdx_qemu[name]:
            raise PodVMError(f"tdx.qemu.{name} must be a non-empty string")
    for name in (
        "measurement_objects",
        "runtime_objects",
        "netdevs",
        "measurement_netdevs",
        "measurement_devices",
        "runtime_devices",
    ):
        require_string_list(tdx_qemu[name], f"tdx.qemu.{name}")
    catalog = profiles["profiles"]
    if not isinstance(catalog, dict) or not catalog:
        raise PodVMError("profiles must contain at least one profile")
    for profile_id, profile in catalog.items():
        allowed = {"cpus", "memory", "sev", "gpu", "tdx_topology", "tdx_processors"}
        if not isinstance(profile, dict) or not {"cpus", "memory"} <= set(profile) <= allowed:
            raise PodVMError(f"profiles.{profile_id} requires cpus, memory, and optional sev")
        validate_profile_dimensions(profile_id, profile, "profiles")
        if profile_variant(profile) == "nvidia":
            validate_gpu_profile(profile_id, profile, kata)
        elif "tdx_topology" in profile:
            raise PodVMError(f"profiles.{profile_id}.tdx_topology requires a gpu layout")
        if profile["cpus"] > 255:
            raise PodVMError(f"profiles.{profile_id}.cpus exceeds the TDX measurement-tool limit")
        if "tdx_processors" in profile:
            selected = require_string_list(profile["tdx_processors"], f"profiles.{profile_id}.tdx_processors")
            if not selected or len(set(selected)) != len(selected) or set(selected) - set(processors):
                raise PodVMError(f"profiles.{profile_id}.tdx_processors must list distinct tdx.processors names")
            if not has_tdx_measurement(profile):
                raise PodVMError(f"profiles.{profile_id}.tdx_processors requires a published TDX launch")
        if "sev" in profile:
            validate_snp_settings(profile["sev"], f"profiles.{profile_id}.sev", partial=True)

    snp = require_exact_keys(profiles["sev"], {"qemu", "defaults"}, "sev")
    snp_qemu = require_exact_keys(
        snp["qemu"],
        {"machine", "memory_backend", "guest", "netdevs", "runtime_devices"},
        "sev.qemu",
    )
    if not isinstance(snp_qemu["machine"], str) or not snp_qemu["machine"]:
        raise PodVMError("sev.qemu.machine must be a non-empty string")
    memory_backend = require_exact_keys(
        snp_qemu["memory_backend"], {"id", "share", "prealloc"}, "sev.qemu.memory_backend"
    )
    if not isinstance(memory_backend["id"], str) or not memory_backend["id"]:
        raise PodVMError("sev.qemu.memory_backend.id must be a non-empty string")
    if not all(isinstance(memory_backend[name], bool) for name in ("share", "prealloc")):
        raise PodVMError("SEV-SNP memory backend flags must be booleans")
    guest = require_exact_keys(
        snp_qemu["guest"],
        {"id", "cbitpos", "reduced_phys_bits", "kernel_hashes"},
        "sev.qemu.guest",
    )
    if not isinstance(guest["id"], str) or not guest["id"]:
        raise PodVMError("sev.qemu.guest.id must be a non-empty string")
    if not all(isinstance(guest[name], int) and not isinstance(guest[name], bool) for name in ("cbitpos", "reduced_phys_bits")):
        raise PodVMError("SEV-SNP cbitpos and reduced_phys_bits must be integers")
    if not isinstance(guest["kernel_hashes"], bool):
        raise PodVMError("sev.qemu.guest.kernel_hashes must be a boolean")
    for name in ("netdevs", "runtime_devices"):
        require_string_list(snp_qemu[name], f"sev.qemu.{name}")
    if tdx_qemu["runtime_devices"] != snp_qemu["runtime_devices"]:
        raise PodVMError("TDX and SEV-SNP runtime device order must match")
    if tdx_qemu["netdevs"] != snp_qemu["netdevs"]:
        raise PodVMError("TDX and SEV-SNP runtime network backends must match")
    if tdx_qemu["measurement_netdevs"] != ["hubport,id=network0,hubid=0"]:
        raise PodVMError("TDX ACPI generation must use the release QEMU hubport backend")
    measurement_devices = [
        device.replace(",romfile=", "") for device in tdx_qemu["measurement_devices"]
    ]
    runtime_pci_devices = [
        device for device in tdx_qemu["runtime_devices"] if not device.startswith("scsi-hd,")
    ]
    if measurement_devices != runtime_pci_devices:
        raise PodVMError("TDX ACPI devices must match runtime devices except for disabled option ROMs")
    if f"memory-backend={memory_backend['id']}" not in snp_qemu["machine"]:
        raise PodVMError("SEV-SNP machine does not reference its memory backend")
    if f"confidential-guest-support={guest['id']}" not in snp_qemu["machine"]:
        raise PodVMError("SEV-SNP machine does not reference its guest object")

    validate_snp_settings(snp["defaults"], "sev.defaults")
    for profile_id in catalog:
        validate_snp_settings(snp_settings(profiles, profile_id), f"profiles.{profile_id}.sev")


GPU_LAYOUTS = {
    ("H100", "pcie", 1): {0},
    ("H200", "pcie", 1): {0},
    ("H100", "pcie-nvlink", 8): {0},
    ("H100", "hgx-hopper", 8): {4},
    ("H200", "hgx-hopper", 8): {4},
    ("B200", "hgx-blackwell", 8): {0},
    ("B300", "hgx-blackwell", 8): {0},
}

TDX_TOPOLOGY_OPTIONAL = {"mmio_apertures", "launch"}
TDX_LAUNCH_MARKERS = {"@bridges", "@synthetic_devices"}
# A GPU launch inherits tdx.kata_launch; it names its QEMU and PCI window and may override these.
TDX_LAUNCH_REQUIRED = {"qemu_source_version", "pci_hole64"}
TDX_LAUNCH_OVERRIDES = {"machine", "smp", "netdevs", "devices"}


def validate_gpu_profile(profile_id: str, profile: dict[str, Any],
                         kata: dict[str, Any] | None = None) -> None:
    gpu = require_exact_keys(profile.get("gpu"),
                             {"family", "platform", "count", "nvswitch_count"},
                             f"profiles.{profile_id}.gpu")
    if (not isinstance(gpu["family"], str) or not isinstance(gpu["platform"], str)
            or any(not isinstance(gpu[name], int) or isinstance(gpu[name], bool)
                   for name in ("count", "nvswitch_count"))):
        raise PodVMError(f"profiles.{profile_id}.gpu has invalid family, platform or counts")
    key = (gpu["family"], gpu["platform"], gpu["count"])
    if key not in GPU_LAYOUTS or gpu["nvswitch_count"] not in GPU_LAYOUTS[key]:
        raise PodVMError(f"profiles.{profile_id}.gpu is not a supported complete NVIDIA layout")
    if "tdx_topology" in profile:
        label = f"profiles.{profile_id}.tdx_topology"
        topology = profile["tdx_topology"]
        required = {"numa", "objects", "bridges", "endpoints", "synthetic_devices", "qemu_globals", "fw_cfg"}
        if (not isinstance(topology, dict) or not required <= set(topology)
                or set(topology) - required - TDX_TOPOLOGY_OPTIONAL):
            raise PodVMError(f"{label} must contain {sorted(required)} "
                             f"and may contain {sorted(TDX_TOPOLOGY_OPTIONAL)}")
        for field in sorted(required):
            require_string_list(topology[field], f"{label}.{field}")
        # With a launch, empty numa/objects/qemu_globals inherit tdx.kata_launch (one flat node).
        if not topology["bridges"] or len(topology["endpoints"]) != gpu["count"] + gpu["nvswitch_count"] or len(topology["synthetic_devices"]) != len(topology["endpoints"]):
            raise PodVMError(f"{label} must describe every GPU/NVSwitch endpoint and the bridges they sit on")
        if any(not value.startswith("vfio-pci,host=") for value in topology["endpoints"]):
            raise PodVMError(f"{label} endpoints must describe VFIO devices")
        if any(value.startswith("vfio-pci,") for value in topology["synthetic_devices"]):
            raise PodVMError(f"{label} requires offline synthetic devices")
        # Omitted apertures: the launch relies on QEMU/firmware defaults, as Kata does.
        if "mmio_apertures" in topology:
            apertures = require_exact_keys(topology["mmio_apertures"], {"below_4g", "above_4g"},
                                            f"{label}.mmio_apertures")
            if any(not isinstance(value, str) or not MEMORY_SIZE.fullmatch(value) for value in apertures.values()):
                raise PodVMError(f"{label} MMIO apertures require concrete sizes")
            encoded = " ".join(topology["qemu_globals"] + topology["fw_cfg"])
            if any(value not in encoded for value in apertures.values()):
                raise PodVMError(f"{label} MMIO apertures are not passed to QEMU")
        if "launch" in topology:
            launch = topology["launch"]
            if (kata is None or not isinstance(launch, dict) or not TDX_LAUNCH_REQUIRED <= set(launch)
                    or set(launch) - TDX_LAUNCH_REQUIRED - TDX_LAUNCH_OVERRIDES):
                raise PodVMError(f"{label}.launch must contain {sorted(TDX_LAUNCH_REQUIRED)} "
                                 f"and may override {sorted(TDX_LAUNCH_OVERRIDES)}")
            effective = tdx_launch(kata, profile, topology, place=False)
            validate_tdx_launch_shape(effective, f"{label}.launch")
            # A -smp that disagrees with profile.cpus would measure another MADT.
            validate_tdx_launch_cpus(effective, effective["numa"], profile["cpus"], f"{label}.launch")


def tdx_launch(kata: dict[str, Any], profile: dict[str, Any],
               topology: dict[str, Any] | None = None, place: bool = True) -> dict[str, Any]:
    """The measured Kata launch of a profile: tdx.kata_launch filled in for its vCPU count and
    memory, then a GPU topology's launch overrides, non-empty lists and (if place) its devices."""
    memory = profile["memory"]
    values = {"cpus": profile["cpus"], "net_vectors": 2 * profile["cpus"] + 2,
              "memory_mb": int(memory[:-1]) * (1024 if memory.endswith("G") else 1)}
    launch = {**kata, **(topology.get("launch", {}) if topology else {})}
    for name, source in (("globals", "qemu_globals"), ("objects", "objects"), ("numa", "numa")):
        if topology and topology[source]:
            launch[name] = topology[source]
    launch["fw_cfg"] = topology["fw_cfg"] if topology else []
    result = {name: [item.format(**values) for item in value] if isinstance(value, list)
              else value.format(**values) if isinstance(value, str) else value
              for name, value in launch.items()}
    if place:
        placed = {"@bridges": topology["bridges"] if topology else [],
                  "@synthetic_devices": topology["synthetic_devices"] if topology else []}
        result["devices"] = [device for value in result["devices"]
                             for device in placed.get(value, [value])]
    return result


def validate_tdx_launch_shape(launch: dict[str, Any], label: str) -> None:
    for field in ("machine", "smp") + (("qemu_source_version",) if "qemu_source_version" in launch else ()):
        if not isinstance(launch[field], str) or not launch[field]:
            raise PodVMError(f"{label}.{field} must be a non-empty string")
    if "pci_hole64" in launch:
        hole64 = require_exact_keys(launch["pci_hole64"], {"start", "end"}, f"{label}.pci_hole64")
        if any(not isinstance(value, str) or not HEX_ADDRESS.fullmatch(value) for value in hole64.values()) \
                or int(hole64["start"], 16) >= int(hole64["end"], 16):
            raise PodVMError(f"{label}.pci_hole64 must be hexadecimal start < end")
    if not launch["machine"].startswith("q35") or "confidential-guest-support" in launch["machine"]:
        raise PodVMError(f"{label}.machine must be a q35 machine without confidential-guest-support, "
                         "since ACPI generation runs without the TDX guest object")
    for field in ("netdevs", "devices"):
        require_string_list(launch[field], f"{label}.{field}")
    if not launch["netdevs"] or not launch["devices"]:
        raise PodVMError(f"{label}.netdevs and .devices must not be empty")
    if any(not value.startswith("hubport,") for value in launch["netdevs"]):
        raise PodVMError(f"{label}.netdevs must use hubport backends for offline ACPI generation")
    if any(value.startswith("vfio-pci,") for value in launch["devices"]):
        raise PodVMError(f"{label}.devices must not contain VFIO devices; use endpoints and synthetic_devices")
    if not any(value.startswith("@") for value in launch["devices"]):
        raise PodVMError(f"{label}.devices must place {sorted(TDX_LAUNCH_MARKERS)}; "
                         "unplaced bridges and synthetic devices would follow the runtime devices "
                         "and shift PCI slots")
    markers = [value for value in launch["devices"] if value.startswith("@")]
    if any(value not in TDX_LAUNCH_MARKERS for value in markers) or len(markers) != len(set(markers)):
        raise PodVMError(f"{label}.devices may place {sorted(TDX_LAUNCH_MARKERS)} once each")


CPU_RANGE = re.compile(r"[0-9]+(?:-[0-9]+)?")
HEX_ADDRESS = re.compile(r"0x[0-9a-f]+")


def qemu_option_groups(value: str) -> list[dict[str, str]]:
    """Split a QEMU argument into option dicts per ';' group; a positional first option has key ""."""
    groups = []
    for group in value.split(";"):
        options = {}
        for index, option in enumerate(group.split(",")):
            key, separator, item = option.partition("=")
            if separator:
                options[key] = item
            else:
                options["" if index == 0 else option] = option
        groups.append(options)
    return groups


def cpu_indices(field: str, label: str) -> set[int]:
    indices: set[int] = set()
    for item in field.split(","):
        match = CPU_RANGE.fullmatch(item)
        if not match:
            raise PodVMError(f"{label} has an unreadable CPU list entry {item!r}")
        first, _, last = item.partition("-")
        indices.update(range(int(first), int(last or first) + 1))
    return indices


def validate_tdx_launch_cpus(launch: dict[str, Any], numa: list[str], cpus: int, label: str) -> None:
    """Require the measured -smp and guest NUMA nodes to describe exactly profile.cpus."""
    # Without cores/threads/sockets a leading value is <cpus>; with them it is sockets.
    smp = qemu_option_groups(launch["smp"])
    if len(smp) != 1:
        raise PodVMError(f"{label}.smp must be a single QEMU -smp argument")
    options = smp[0]
    unknown = sorted(key for key in options if key not in
                     {"", "cpus", "maxcpus", "cores", "threads", "sockets"})
    if unknown:
        raise PodVMError(f"{label}.smp has unsupported options {unknown}")
    legacy = not ({"cores", "threads", "sockets"} & options.keys())
    if legacy:
        if "cpus" in options:
            raise PodVMError(f"{label}.smp must not have both a positional value and cpus")
        positional = options.get("", "")
        if not positional.isdigit():
            raise PodVMError(f"{label}.smp must start with a numeric <cpus> operand")
        threads = cores = sockets = 1
        described = int(positional)
        if "maxcpus" in options and int(options["maxcpus"]) != described:
            raise PodVMError(f"{label}.smp maxcpus does not match its <cpus> operand")
    else:
        if {"cpus", "maxcpus"} & options.keys():
            raise PodVMError(f"{label}.smp must not mix cpus/maxcpus with a cores/threads "
                             "topology; QEMU scopes a positional cpus value to threads")
        try:
            threads = int(options["threads"]) if "threads" in options else 1
            cores = int(options["cores"]) if "cores" in options else 1
            sockets = int(options["sockets"]) if "sockets" in options else (
                int(options[""]) if "" in options else 1)
        except ValueError as error:
            raise PodVMError(f"{label}.smp has a non-numeric topology: {error}") from error
        if min(threads, cores, sockets) < 1:
            raise PodVMError(f"{label}.smp topology values must be positive")
        described = threads * cores * sockets
    if described != cpus:
        raise PodVMError(f"{label}.smp describes {described} CPUs but profiles.cpus is {cpus}")
    if not numa:
        # No guest NUMA (flat root ports).
        return
    # A leading positional value is the entry type; a bare one is a node.
    node_types = {"node", "cpu", "mem", "dist", "hmat-lb", "hmat-cache"}
    nodes = []
    for group in qemu_option_groups(";".join(numa)):
        kind = group.get("type") or group.get("") or "node"
        if kind not in node_types:
            raise PodVMError(f"{label} NUMA entry has an unknown type {kind!r}")
        if kind == "node":
            nodes.append(group)
    if not nodes:
        raise PodVMError(f"{label} needs guest NUMA nodes describing profiles.cpus")
    if len(nodes) == 1 and "cpus" not in nodes[0]:
        # A lone node without cpus holds every CPU (Kata with enable_numa = false).
        return
    covered: set[int] = set()
    for index, node in enumerate(nodes):
        name = f"{label} NUMA node {node.get('nodeid', index)}"
        if "cpus" not in node:
            raise PodVMError(f"{name} has no cpus list")
        covered |= cpu_indices(node["cpus"], f"{name} cpus")
    if covered != set(range(cpus)):
        gaps = sorted(set(range(cpus)) - covered)
        extra = sorted(covered - set(range(cpus)))
        raise PodVMError(f"{label} NUMA nodes must cover CPUs 0-{cpus - 1}: "
                         f"missing {gaps[:8]}, unexpected {extra[:8]}")


def tdx_measurement_devices(qemu: dict[str, Any], topology: dict[str, Any] | None) -> list[str]:
    """The -device list of a GPU profile without a launch: generic devices, then its topology."""
    if not topology:
        return list(qemu["measurement_devices"])
    return qemu["measurement_devices"] + topology["bridges"] + topology["synthetic_devices"]


def validate_snp_settings(settings: Any, label: str, *, partial: bool = False) -> None:
    expected = {"vcpu_types", "vmm_type", "guest_features"}
    if not isinstance(settings, dict):
        raise PodVMError(f"{label} must be a mapping")
    valid_keys = set(settings) <= expected if partial else set(settings) == expected
    if not valid_keys:
        raise PodVMError(f"{label} must contain {'only ' if partial else ''}{sorted(expected)}")
    if "vcpu_types" in settings:
        models = require_string_list(settings["vcpu_types"], f"{label}.vcpu_types")
        if not models or len(set(models)) != len(models):
            raise PodVMError(f"{label}.vcpu_types must be non-empty and unique")
        for model in models:
            if model not in SNP_VCPU_TYPES:
                raise PodVMError(f"unsupported SEV-SNP vcpu_type: {model!r}")
    if "vmm_type" in settings and settings["vmm_type"] != "QEMU":
        raise PodVMError("the bundled launcher supports only the QEMU SEV-SNP VMM type")
    if "guest_features" in settings:
        features = settings["guest_features"]
        if not isinstance(features, str) or not GUEST_FEATURES.fullmatch(features):
            raise PodVMError(f"{label}.guest_features must be quoted lowercase hex")


def snp_settings(profiles: dict[str, Any], profile_id: str) -> dict[str, Any]:
    return {**profiles["sev"]["defaults"], **profiles["profiles"][profile_id].get("sev", {})}


def resolved_profile(
    profiles: dict[str, Any], profile_id: str, tee: str, cpu_model: str | None = None
) -> dict[str, Any]:
    profile = profiles["profiles"][profile_id]
    resolved = {"cpus": profile["cpus"], "memory": profile["memory"]}
    if tee == "tdx":
        if cpu_model is None:
            return resolved
        if cpu_model not in tdx_processors(profiles, profile_id):
            raise PodVMError(f"processor {cpu_model!r} is not declared for profile {profile_id}")
        # The one host-CPU-specific input; it lands in RTMR0.
        return {**resolved, "smbios_processor_id": profiles["tdx"]["processors"][cpu_model]}
    if tee != "sev":
        raise PodVMError(f"unsupported TEE: {tee!r}")
    settings = snp_settings(profiles, profile_id)
    if cpu_model not in settings["vcpu_types"]:
        raise PodVMError(f"CPU model {cpu_model!r} is not endorsed for profile {profile_id}")
    return {
        **resolved,
        "vcpu_type": cpu_model,
        "vmm_type": settings["vmm_type"],
        "guest_features": settings["guest_features"],
    }


def oci_tag_ref(item: dict[str, Any]) -> str:
    return f"{item['repository']}:{item['tag']}"


def oci_digest_ref(item: dict[str, Any]) -> str:
    return f"{item['repository']}@{item['digest']}"


def verify_oci(config: dict[str, Any], provenance: bool, variant: str = "cpu") -> None:
    require_tool("oras")
    for name, item in config["oci"].items():
        if variant == "cpu" and name.startswith("nvidia_"):
            continue
        resolved = capture(["oras", "resolve", oci_tag_ref(item)]).splitlines()[-1]
        if resolved != item["digest"]:
            raise PodVMError(
                f"OCI tag drift for {name}: locked {item['digest']}, registry returned {resolved}"
            )
        log(f"verified OCI digest: {name} {resolved}")
        if provenance and item.get("provenance") == "digest-only-smoke":
            log(f"{name}: digest-verified smoke tooling; upstream shim job publishes no attestation")
        elif provenance and name == "nvidia_rootfs":
            verify_nvidia_payload_manifest(item)
        elif provenance and item.get("source_repository"):
            verify_attestation(name, item)


def verify_nvidia_payload_manifest(item: dict[str, Any]) -> None:
    manifest = json.loads(capture(["oras", "manifest", "fetch", oci_digest_ref(item)]))
    layers = {layer.get("annotations", {}).get("org.opencontainers.image.title"): layer.get("digest")
              for layer in manifest.get("layers", [])}
    expected = {
        "kata-static-rootfs-image-nvidia-gpu-confidential.tar.zst": "sha256:" + item["payload_sha256"],
        "rootfs-image-nvidia-gpu-confidential-version": "sha256:" + item["version_sha256"],
    }
    if any(layers.get(name) != digest for name, digest in expected.items()):
        raise PodVMError("NVIDIA rootfs OCI manifest payload checksums differ from versions.yaml")
    log("NVIDIA rootfs payload digests verified; upstream publishes no Sigstore attestation")


def verify_attestation(name: str, item: dict[str, Any]) -> None:
    require_tool("gh")
    expected = item["source_revision"]
    matches = []
    subject = oci_digest_ref(item)
    try:
        discovery = json.loads(capture(["oras", "discover", subject, "--format", "json"]))
    except json.JSONDecodeError as exc:
        raise PodVMError(f"invalid OCI referrer discovery output for {name}") from exc
    manifests = [
        entry
        for entry in discovery.get("manifests", [])
        if "sigstore.bundle" in str(entry.get("artifactType", ""))
    ]
    if not manifests:
        raise PodVMError(f"{name} has no Sigstore attestation referrer")
    with tempfile.TemporaryDirectory(prefix="podvm-attestation-") as temporary:
        for manifest_index, manifest in enumerate(manifests):
            manifest_ref = f"{item['repository']}@{manifest['digest']}"
            try:
                descriptor = json.loads(
                    capture(["oras", "manifest", "fetch", manifest_ref, "--format", "json"])
                )
            except json.JSONDecodeError as exc:
                raise PodVMError(f"invalid attestation manifest for {name}") from exc
            layers = [
                layer
                for layer in descriptor.get("content", descriptor).get("layers", [])
                if "sigstore.bundle" in str(layer.get("mediaType", ""))
            ]
            for layer_index, layer in enumerate(layers):
                bundle = Path(temporary) / f"{manifest_index}-{layer_index}.jsonl"
                run(
                    [
                        "oras",
                        "blob",
                        "fetch",
                        "--no-tty",
                        f"{item['repository']}@{layer['digest']}",
                        "--output",
                        str(bundle),
                    ]
                )
                output = capture(
                    [
                        "gh",
                        "attestation",
                        "verify",
                        "oci://" + subject,
                        "--bundle",
                        str(bundle),
                        "--repo",
                        item["source_repository"],
                        "--format",
                        "json",
                    ]
                )
                try:
                    attestations = json.loads(output)
                except json.JSONDecodeError as exc:
                    raise PodVMError(f"invalid gh attestation output for {name}") from exc
                for entry in attestations if isinstance(attestations, list) else []:
                    cert = (
                        entry.get("verificationResult", {})
                        .get("signature", {})
                        .get("certificate", {})
                    )
                    if (
                        cert.get("sourceRepositoryDigest") == expected
                        and cert.get("githubWorkflowSHA") == expected
                        and cert.get("githubWorkflowRef") == "refs/heads/main"
                        and cert.get("githubWorkflowTrigger") in {"push", "workflow_dispatch"}
                        and cert.get("runnerEnvironment") == "github-hosted"
                    ):
                        matches.append(cert)
    if not matches:
        raise PodVMError(f"{name} has no acceptable GitHub-hosted attestation for {expected}")
    log(f"verified upstream provenance: {name}")


def clone_exact(source: dict[str, Any], destination: Path) -> None:
    destination.mkdir(parents=True)
    run(["git", "init", "--quiet"], cwd=destination)
    run(["git", "remote", "add", "origin", source["repository"]], cwd=destination)
    run(["git", "fetch", "--depth=1", "origin", source["revision"]], cwd=destination)
    run(["git", "checkout", "--detach", "FETCH_HEAD"], cwd=destination)
    actual = capture(["git", "rev-parse", "HEAD"], cwd=destination)
    if actual != source["revision"]:
        raise PodVMError(f"source checkout mismatch: expected {source['revision']}, got {actual}")


# Suites mkosi enables for Ubuntu (mkosi/distribution/ubuntu.py).
UBUNTU_APT_SUITES = ("noble", "noble-updates", "noble-security")


def cache_has_apt_indexes(cache: Path, suites: Sequence[str] = UBUNTU_APT_SUITES) -> bool:
    """Whether a restored mkosi cache holds the apt indexes mkosi will rely on.

    With CacheOnly=always mkosi never runs `apt-get update`, so a cache missing a Packages index
    makes apt resolve no candidates at all and the install dies on "Unable to locate package".
    mkosi keeps indexes in <cache>/*.metadata.cache/lib/apt/lists; apt only writes a suite's
    Packages index after the corresponding Release file has been verified, so a present
    *_Packages file also means the signature chain was intact when the cache was produced.
    """
    found = False
    for lists in cache.glob("*.metadata.cache/lib/apt/lists"):
        if not lists.is_dir():
            continue
        found = True
        for suite in suites:
            indexes = [*lists.glob(f"*_dists_{suite}_*_Packages"),
                       *lists.glob(f"*_dists_{suite}_*_Packages.gz"),
                       *lists.glob(f"*_dists_{suite}_*_Packages.xz")]
            if not any(p.is_file() and p.stat().st_size > 0 for p in indexes):
                return False
    # No lists directory at all means nothing was cached; do not report that as usable.
    return found


def store_mkosi_cache(exported: Path, cache_dir: Path, cache_key: str, allowed_root: Path) -> None:
    safe_clean(cache_dir, allowed_root)
    # safe_clean recreates the directory; moving onto it would nest the export.
    cache_dir.rmdir()
    shutil.move(str(exported), str(cache_dir))
    (cache_dir / ".seeded").write_text(cache_key + "\n")


def patch_caa(caa: Path, config: dict[str, Any], cache_dir: Path | None = None) -> str:
    podvm = caa / "src" / "cloud-api-adaptor" / "podvm"
    dockerfile = podvm / "Dockerfile.mkosi"
    text = dockerfile.read_text()
    expected_base = "FROM " + config["build_inputs"]["ubuntu_container"] + " AS builder"
    if expected_base not in text:
        raise PodVMError("CAA mkosi builder base does not match versions.yaml")
    binaries_path = podvm / "Dockerfile.podvm_binaries"
    binaries_dockerfile = binaries_path.read_text()
    if expected_base not in binaries_dockerfile:
        raise PodVMError("CAA binaries builder base does not match versions.yaml")
    binaries_apt = "RUN apt-get update && \\\n    apt-get install -y"
    if binaries_apt not in binaries_dockerfile:
        raise PodVMError("CAA binaries Dockerfile no longer matches the expected apt layout")
    binaries_path.write_text(binaries_dockerfile.replace(
        binaries_apt,
        'RUN for attempt in 1 2 3 4 5; do apt-get -o Acquire::Retries=5 -o APT::Update::Error-Mode=any update && break; '
        '[ "$attempt" -lt 5 ] || exit 1; sleep $((attempt * 5)); done && \\\n    apt-get -o Acquire::Retries=5 install -y',
        1,
    ))
    upstream_versions = (caa / "src" / "cloud-api-adaptor" / "versions.yaml").read_text()
    expected_tool_lines = (
        f"golang: {config['build_inputs']['go']}",
        f"mkosi: {config['build_inputs']['mkosi']}",
        f"oras: {config['build_inputs']['oras']}",
        f"protoc: {config['build_inputs']['protoc']}",
    )
    if any(line not in upstream_versions for line in expected_tool_lines):
        raise PodVMError("CAA build tool versions do not match versions.yaml")

    mkosi_conf = podvm / "mkosi.conf"
    conf_text = mkosi_conf.read_text()
    marker = "Release=noble\n"
    if marker not in conf_text:
        raise PodVMError("cannot configure the Ubuntu snapshot in mkosi.conf")
    snapshot = config["platform"]["snapshot"]
    conf_text = conf_text.replace(marker, marker + f"Snapshot={snapshot}\n")

    system = podvm / "mkosi.images" / "system"
    (system / "mkosi.conf").write_text(
        "[Content]\nBootable=no\n[Output]\nFormat=directory\nOutput=system\nManifestFormat=json\n"
    )
    ubuntu = system / "mkosi.conf.d" / "ubuntu.conf"
    # A non-bootable mkosi directory does not add an init provider automatically.
    # Ubuntu ships /sbin/init in systemd-sysv, separately from systemd itself.
    ubuntu.write_text(ubuntu.read_text().replace("    linux-image-generic\n", "    systemd-sysv\n"))
    with ubuntu.open("a") as stream:
        stream.write("\n[Content]\nPackages=\n    cryptsetup-bin\n    libseccomp2\n    chrony\n")
    (system / "mkosi.conf.d/ubuntu-bootable.conf").unlink()

    cache_key = hashlib.sha256(json.dumps({
        "ubuntu_container": config["build_inputs"]["ubuntu_container"],
        "mkosi": config["sources"]["mkosi"]["revision"],
        "mkosi_conf": conf_text,
        "system_conf": (system / "mkosi.conf").read_text(),
        "ubuntu_conf": ubuntu.read_text(),
    }, sort_keys=True).encode()).hexdigest()

    # mkosi sets APT_CONFIG inside its own sandbox_tree, ignoring container /etc/apt.
    # Disable HTTP pipelining so parallel builds do not trip snapshot.ubuntu.com's nginx 503 limit,
    # and fail apt-get update immediately on 503 instead of ignoring missing Release lists.
    apt_conf = podvm / "mkosi.sandbox/etc/apt/apt.conf.d/99podvm-snapshot.conf"
    apt_conf.parent.mkdir(parents=True, exist_ok=True)
    apt_conf.write_text(
        'Acquire::Retries "10";\n'
        'Acquire::http::Timeout "30";\n'
        'Acquire::https::Timeout "30";\n'
        'Acquire::http::Pipeline-Depth "0";\n'
        'Acquire::Queue-Mode "access";\n'
        'APT::Update::Error-Mode "any";\n'
    )
    mkosi_cache = podvm / "mkosi.cache"
    mkosi_cache.mkdir(exist_ok=True)
    seeded = (cache_dir is not None and (cache_dir / ".seeded").is_file()
              and (cache_dir / ".seeded").read_text().strip() == cache_key)
    if cache_dir is not None and cache_dir.is_dir():
        shutil.copytree(cache_dir, mkosi_cache, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns(".seeded"))
    # CacheOnly=always makes mkosi skip `apt-get update` entirely (v26 __init__.py:4821), so a
    # restored cache without usable package indexes fails with "Unable to locate package".
    # Use offline mode only when the cache has indexes for every enabled suite.
    if seeded and not cache_has_apt_indexes(mkosi_cache):
        seeded = False
    conf_text += (
        "\n[Build]\n"
        "CacheDirectory=/image/mkosi.cache\n"
        "PackageCacheDirectory=/image/mkosi.cache\n"
        "CacheKey=ubuntu-noble-x86-64\n"
        "SandboxTrees=/image/mkosi.sandbox\n"
        f"CacheOnly={'always' if seeded else 'never'}\n"
    )
    mkosi_conf.write_text(conf_text)

    old_apt = "RUN apt-get update && \\\n\tapt-get install -y \\"
    old_clone = 'RUN git clone -b "$MKOSI_VERSION" https://github.com/systemd/mkosi'
    old_mkosi = "COPY mkosi.conf /image/mkosi.conf\nRUN --security=insecure mkosi --profile=$PROFILE --image-version=$IMAGE_VERSION"
    new_clone = (
        'RUN git init mkosi && git -C mkosi remote add origin https://github.com/systemd/mkosi '
        '&& git -C mkosi fetch --depth=1 origin "$MKOSI_VERSION" '
        '&& git -C mkosi reset --hard FETCH_HEAD'
    )
    if (old_apt not in text or old_clone not in text or old_mkosi not in text
            or "COPY --from=builder /image/build/system.raw /" not in text):
        raise PodVMError("pinned CAA Dockerfile no longer matches the expected v0.22.0 layout")
    # APT treats HTTP 503 without Retry-After as non-transient; retry mkosi with jitter while
    # retaining already-fetched .deb archives in /image/mkosi.cache, then export the cache. This
    # runs on the seeded path too: the cache is only exported from here, so a seeded build that
    # did not export would keep reusing the same cache forever.
    mkosi_run = (
        "RUN --security=insecure bash -euc '"
        'for attempt in 1 2 3 4 5 6; do rm -rf /image/build/* && '
        'if mkosi --profile="$PROFILE" --image-version="$IMAGE_VERSION"; then break; fi; '
        '[ "$attempt" -lt 6 ] || exit 1; sleep $((attempt * 15 + RANDOM % 10)); done && '
        'rm -rf /image/mkosi.cache/cache/apt/archives/partial '
        '/image/mkosi.cache/*.metadata.cache/lib/apt/lists/partial '
        '/image/mkosi.cache/cache/apt/archives/lock '
        '/image/mkosi.cache/*.metadata.cache/lib/apt/lists/lock && '
        'chmod -R u+rwX,go+rX /image/mkosi.cache && '
        "cp -a /image/mkosi.cache /image/build/.mkosi-cache'"
    )
    text = text.replace(
        old_apt,
        'RUN for attempt in 1 2 3 4 5; do apt-get -o Acquire::Retries=5 -o APT::Update::Error-Mode=any update && break; '
        '[ "$attempt" -lt 5 ] || exit 1; sleep $((attempt * 5)); done && \\\n\tapt-get -o Acquire::Retries=5 install -y \\',
        1,
    )
    text = text.replace(old_clone, new_clone)
    text = text.replace(
        old_mkosi,
        "COPY mkosi.sandbox /image/mkosi.sandbox\n"
        "COPY mkosi.cache /image/mkosi.cache\n"
        f"COPY mkosi.conf /image/mkosi.conf\n{mkosi_run}",
    )
    text = text.replace("COPY --from=builder /image/build/system.raw /", "COPY --from=builder /image/build/ /")
    dockerfile.write_text(text)

    # Discard cloud platform presets, repart definitions and unit drop-ins.
    skeleton = system / "mkosi.skeleton"
    for relative in ("usr/lib/systemd/system", "usr/lib/systemd/system-preset", "usr/lib/repart.d"):
        shutil.rmtree(skeleton / relative)
    # A directory rootfs needs neither the CAA UKI nor its initrd dependency.
    shutil.rmtree(podvm / "mkosi.images" / "initrd")
    finalize = system / "mkosi.finalize.chroot"
    text = finalize.read_text().split("# Conditional SFTP support:")[0]
    resolver_setup = (
        "# Set up /etc/resolv.conf symlink if not already present\n"
        "if [ ! -e /etc/resolv.conf ]; then\n"
        "    ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf\n"
        "fi\n"
    )
    if resolver_setup not in text:
        raise PodVMError("pinned CAA resolver setup changed")
    # We skip Kata's rootfs builder, which normally creates this mount target.
    # A dangling resolved symlink makes the agent silently skip guest DNS.
    text = text.replace(resolver_setup, (
        "# Kata Agent bind-mounts sandbox DNS onto this regular file.\n"
        "rm -f /etc/resolv.conf\n"
        "install -m 0644 /dev/null /etc/resolv.conf\n"
    ))
    # The partition table is unmeasured, so the host could add partitions for GPT auto-discovery
    # to mount or swap onto. The guest doesn't need it: the root is on the measured command line.
    gpt_auto_mask = (
        "\nmkdir -p /etc/systemd/system-generators\n"
        "ln -sf /dev/null /etc/systemd/system-generators/systemd-gpt-auto-generator\n"
    )
    finalize.write_text(text + gpt_auto_mask + "\nsystemctl set-default kata-containers.target\n")
    makefile = podvm / "Makefile"
    text = makefile.read_text()
    conversion = "\tqemu-img convert -f raw -O qcow2 build/system.raw build/podvm-ubuntu-$(DISTRO_ARCH).qcow2\n"
    if conversion not in text:
        raise PodVMError("pinned CAA image conversion changed")
    makefile.write_text(text.replace(conversion, ""))
    return cache_key


def patch_image_builder(kata: Path) -> None:
    run(["git", "apply", str(ROOT / "assets/patches/kata-image-builder-errors.patch")], cwd=kata)
    shutil.copy2(ROOT / "assets/image-builder-loop.sh",
                 kata / "tools/osbuilder/image-builder/podvm-loop.sh")


def guest_identity(version: str, revision: str) -> dict[str, str]:
    if not isinstance(version, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+~^-]*", version):
        raise PodVMError("release version must start with an alphanumeric character and contain only A-Z, a-z, 0-9, ., _, +, ~, ^, -")
    if not isinstance(revision, str) or not HEX40.fullmatch(revision):
        raise PodVMError("release source revision must be a full 40-character commit SHA")
    return {"IMAGE_ID": "podvm", "IMAGE_VERSION": version, "PODVM_SOURCE_REVISION": revision}


def configure_guest_identity(podvm: Path, identity: dict[str, str]) -> None:
    postinst = podvm / "mkosi.images/system/mkosi.postinst"
    text = postinst.read_text()
    original = (
        '{\n'
        '  echo "IMAGE_ID=\\"podvm\\""\n'
        '  echo "IMAGE_VERSION=\\"${IMAGE_VERSION-v0.0.0}\\""\n'
        '  echo "VARIANT_ID=\\"${VARIANT_ID}\\""\n'
        '} >> "${BUILDROOT}/etc/os-release"\n'
    )
    if text.count(original) != 1:
        raise PodVMError("pinned CAA os-release setup changed")
    # Replace upstream identity, preserving Ubuntu's fields and the image variant.
    replacement = (
        "sed -i '/^IMAGE_ID=/d; /^IMAGE_VERSION=/d; /^PODVM_SOURCE_REVISION=/d' "
        '"${BUILDROOT}/etc/os-release"\n{\n'
    )
    for key, value in identity.items():
        assignment = shlex.quote(f'{key}="{value}"')
        replacement += f"  printf '%s\\n' {assignment}\n"
    replacement += (
        '  echo "VARIANT_ID=\\"${VARIANT_ID}\\""\n'
        '} >> "${BUILDROOT}/etc/os-release"\n'
    )
    postinst.write_text(text.replace(original, replacement))


def validate_guest_identity(rootfs: Path, identity: dict[str, str]) -> None:
    path = rootfs / "etc/os-release"
    if not path.is_file():
        raise PodVMError("guest is missing /etc/os-release")
    fields = {key: [] for key in identity}
    try:
        for line in path.read_text().splitlines():
            key, separator, value = line.partition("=")
            if separator and key in fields:
                fields[key].append(shlex.split(value))
    except ValueError as exc:
        raise PodVMError("invalid guest /etc/os-release") from exc
    if any(fields[key] != [[value]] for key, value in identity.items()):
        raise PodVMError("guest /etc/os-release does not match the requested PodVM identity")


def patch_agent(kata: Path) -> None:
    for name in ("kata-model-mounts.patch", "kata-static-cdi.patch",
                 "kata-time-sync.patch", "kata-log-drain.patch", "kata-net-policy.patch"):
        run(["git", "apply", str(ROOT / "assets/patches" / name)], cwd=kata)
    shutil.copy2(ROOT / "assets/agent-model-mounts.rs", kata / "src/agent/src/model_mounts.rs")
    shutil.copy2(ROOT / "assets/agent-time-sync.rs", kata / "src/agent/src/time_sync.rs")
    shutil.copy2(ROOT / "assets/agent-net-policy.rs", kata / "src/agent/src/net_policy.rs")
    # build-model-components.sh compiles this into the object net_policy.rs embeds.
    shutil.copy2(ROOT / "assets/net-policy.bpf.c", kata / "src/agent/src/net_policy.bpf.c")
    shutil.copy2(ROOT / "assets/model-block-policy.example.json", kata / "src/agent/src/model-block-policy.example.json")


def model_builder(config: dict[str, Any]) -> str:
    fingerprint = hashlib.sha256(json.dumps({
        "rust": config["build_inputs"]["agent_rust_container"],
        "snapshot": config["build_inputs"]["agent_debian_snapshot"],
        "go": config["build_inputs"]["go"], "go_sha256": config["build_inputs"]["go_sha256"],
        "dockerfile": sha256(ROOT / "assets/model-builder.Dockerfile"),
    }, sort_keys=True).encode()).hexdigest()[:16]
    image = f"podvm-model-builder:{fingerprint}"
    run(["docker", "build", "--build-arg", f"BUILDER={config['build_inputs']['agent_rust_container']}",
         "--build-arg", f"DEBIAN_SNAPSHOT={config['build_inputs']['agent_debian_snapshot']}",
         "--build-arg", f"GO_VERSION={config['build_inputs']['go']}",
         "--build-arg", f"GO_SHA256={config['build_inputs']['go_sha256']}",
         "-f", str(ROOT / "assets/model-builder.Dockerfile"), "-t", image, str(ROOT / "assets")])
    return image


def build_model_components(kata: Path, tree: Path, config: dict[str, Any], work: Path) -> None:
    image = model_builder(config)
    output = work / "model-components"
    output.mkdir(parents=True, exist_ok=True)
    run(["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}",
         "-e", "CARGO_HOME=/kata/.cargo", "-e", "GOPATH=/out/go", "-e", "GOCACHE=/out/go-cache",
         "-v", f"{kata.resolve()}:/kata", "-v", f"{(ROOT / 'assets/model-mount').resolve()}:/model-mount:ro",
         "-v", f"{(ROOT / 'assets/build-model-components.sh').resolve()}:/build.sh:ro",
         "-v", f"{output.resolve()}:/out", image, "bash", "/build.sh"])
    origin = load_json(output / "modelwrap.info")
    source = config["sources"]["modelwrap"]
    if (origin.get("Version") != source["tag"]
            or origin.get("Origin", {}).get("Hash") != source["revision"]
            or origin.get("Origin", {}).get("URL", "").removesuffix(".git") != source["repository"].removesuffix(".git")):
        raise PodVMError("modelwrap Go module origin does not match versions.yaml")
    for name in ("kata-agent", "podvm-model-mount"):
        shutil.copy2(output / name, tree / "usr/local/bin" / name)
    dump_json(tree / "etc/modelwrap-build.json", {
        "modelwrap": config["sources"]["modelwrap"],
        "agent_source": config["sources"]["kata_containers"],
        "agent_patch_sha256": sha256(ROOT / "assets/patches/kata-model-mounts.patch"),
        "agent_cdi_patch_sha256": sha256(ROOT / "assets/patches/kata-static-cdi.patch"),
        "agent_log_drain_patch_sha256": sha256(ROOT / "assets/patches/kata-log-drain.patch"),
        "agent_time_patch_sha256": sha256(ROOT / "assets/patches/kata-time-sync.patch"),
        "agent_time_module_sha256": sha256(ROOT / "assets/agent-time-sync.rs"),
        "agent_net_policy_patch_sha256": sha256(ROOT / "assets/patches/kata-net-policy.patch"),
        "agent_net_policy_module_sha256": sha256(ROOT / "assets/agent-net-policy.rs"),
        "agent_net_policy_programs_sha256": sha256(ROOT / "assets/net-policy.bpf.c"),
        "agent_net_policy_object_sha256": sha256(output / "net_policy.bpf.o"),
        "agent_module_sha256": sha256(ROOT / "assets/agent-model-mounts.rs"),
        "builder_image": capture(["docker", "image", "inspect", "--format", "{{.Id}}", image]),
        "go_sum_sha256": sha256(ROOT / "assets/model-mount/go.sum"),
        "binaries": {name: sha256(output / name) for name in ("kata-agent", "podvm-model-mount")},
    })


def install_local_guest(podvm: Path, kata: Path) -> None:
    tree = podvm / "resources" / "binaries-tree"
    units = tree / "etc/systemd/system"
    units.mkdir(parents=True, exist_ok=True)
    # The CAA overlay owns these units: replace its peerpod boot orchestration.
    for path in list(units.iterdir()):
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink()
    for name in ("agent-protocol-forwarder", "process-user-data", "kata-agent-clean", "setup-nat-for-imds.sh",
                 "setup-scratch-storage", "luks-encrypt-storage"):
        (tree / "usr/local/bin" / name).unlink(missing_ok=True)
    shutil.copytree(ROOT / "assets/guest", tree, dirs_exist_ok=True)
    for name in ("chrony.service", "chronyd.service", "systemd-timesyncd.service"):
        (units / name).symlink_to("/dev/null")
    for name in ("auth.conf", "policy.conf"):
        (tree / "etc/tmpfiles.d" / name).unlink(missing_ok=True)
    policy = tree / "etc/kata-opa/default-policy.rego"
    policy.unlink(missing_ok=True)
    policy.symlink_to("allow-all.rego")
    service = (kata / "src/agent/kata-agent.service.in").read_text()
    service = service.replace("@BINDIR@/@AGENT_NAME@", "/usr/local/bin/kata-agent --config /etc/agent-config.toml")
    service = service.replace("[Unit]\n", "[Unit]\nRequires=var.mount\nAfter=var.mount\n")
    (units / "kata-agent.service").write_text(service)
    target = (kata / "src/agent/kata-containers.target").read_text()
    target = target.replace("Wants=chronyd.service\n", "")
    target += "Requires=var.mount\nWants=podvm-time-sync.service attestation-agent.service confidential-data-hub.service api-server-rest.service\n"
    (units / "kata-containers.target").write_text(target)
    preset = tree / "etc/systemd/system-preset/30-coco.preset"
    preset.parent.mkdir(parents=True, exist_ok=True)
    preset.write_text("disable *\n")


def verity_fields(value: str) -> dict[str, str]:
    try:
        pairs = [item.split("=", 1) for item in value.strip().split(",")]
        fields = dict(pairs)
    except ValueError as exc:
        raise PodVMError("invalid kernel_verity_params") from exc
    expected = {"root_hash", "salt", "data_blocks", "data_block_size", "hash_block_size"}
    if len(pairs) != 5 or set(fields) != expected:
        raise PodVMError("kernel_verity_params requires exactly five Kata verity fields")
    if not re.fullmatch(r"[0-9a-f]{64}", fields["root_hash"]) or not re.fullmatch(r"[0-9a-f]+", fields["salt"]):
        raise PodVMError("invalid verity root hash or salt")
    for name in ("data_blocks", "data_block_size", "hash_block_size"):
        if not fields[name].isdigit() or int(fields[name]) <= 0:
            raise PodVMError(f"invalid verity {name}")
    if int(fields["data_block_size"]) % 512:
        raise PodVMError("verity data block size must be a multiple of 512")
    return fields


ADDITIONAL_KERNEL_PARAMS = (
    "cgroup_no_v1=all systemd.unified_cgroup_hierarchy=1 agent.visible_cdi_devices=true"
)
# NVIDIA runtime-config kernel_params, shipped in the bundle's configuration fragment.
NVIDIA_CONFIG_KERNEL_PARAMS = "pci=realloc pci=nocrs pci=assign-busses"


def kata_cmdline(verity: str, variant: str = "cpu") -> str:
    v = verity_fields(verity)
    sectors = int(v["data_blocks"]) * (int(v["data_block_size"]) // 512)
    dm = (f"dm-verity,,,ro,0 {sectors} verity 1 /dev/vda1 /dev/vda2 "
          f"{v['data_block_size']} {v['hash_block_size']} {v['data_blocks']} 0 sha256 {v['root_hash']} {v['salt']}")
    common = ("tsc=reliable no_timer_check rcupdate.rcu_expedited=1 i8042.direct=1 "
            "i8042.dumbkbd=1 i8042.nopnp=1 i8042.noaux=1 noreplace-smp reboot=k "
            "cryptomgr.notests net.ifnames=0 pci=lastbus=0 "
            f'dm-mod.create="{dm}" root=/dev/dm-0 rootflags=data=ordered,errors=remount-ro '
            "ro rootfstype=ext4 console=hvc0 console=hvc1 quiet systemd.show_status=false "
            "panic=1 selinux=0 ")
    shim = ("systemd.unit=kata-containers.target "
            "systemd.mask=systemd-networkd.service systemd.mask=systemd-networkd.socket "
            "scsi_mod.scan=none ")
    if variant == "nvidia":
        # Go shim order: agent params, then the runtime config's kernel_params, then the
        # kernel_params annotation (which displaces earlier params with the same key).
        return (common + shim + "agent.launch_process_timeout=15 "
                + NVIDIA_CONFIG_KERNEL_PARAMS + " " + ADDITIONAL_KERNEL_PARAMS)
    return common + shim + "agent.launch_process_timeout=6 " + ADDITIONAL_KERNEL_PARAMS


def require_kernel_config(text: str) -> None:
    required = ("EXT4_FS", "VIRTIO_BLK", "VIRTIO_PCI", "BLK_DEV_DM", "DM_INIT", "DM_VERITY",
                 "VIRTIO_VSOCKETS", "SEV_GUEST", "INTEL_TDX_GUEST", "TDX_GUEST_DRIVER",
                 "BLK_DEV_LOOP", "EROFS_FS")
    for name in required:
        if f"CONFIG_{name}=y\n" not in text:
            raise PodVMError(f"Kata kernel requires CONFIG_{name}=y for initrd-free boot")
    for name in ("BPF_SYSCALL", "CGROUP_BPF", "SOCK_CGROUP_DATA"):
        if f"CONFIG_{name}=y\n" not in text:
            raise PodVMError(
                f"Kata kernel requires CONFIG_{name}=y for network-policy enforcement")


def install_kernel(staging: Path, config: dict[str, Any], temp: Path, variant: str = "cpu") -> None:
    pulled, unpacked = temp / "kernel", temp / "kernel-unpacked"
    pull_oci(config["oci"]["nvidia_kernel" if variant == "nvidia" else "kernel"], pulled)
    archive = pulled / "kata-static-kernel-nvidia-gpu.tar.zst" if variant == "nvidia" else only_archive(pulled)
    if variant == "nvidia" and not archive.is_file():
        raise PodVMError("NVIDIA kernel OCI payload is missing its kernel archive")
    extract_archive(archive, unpacked)
    for pattern, output in (("vmlinuz-*", "vmlinuz"), ("config-*", "kernel.config")):
        candidates = [p for p in unpacked.rglob(pattern)
                      if p.is_file() and not p.is_symlink() and not p.name.endswith(".container")]
        if len(candidates) != 1:
            raise PodVMError(f"cannot uniquely locate Kata {output}")
        shutil.copy2(candidates[0], staging / output)
    text = (staging / "kernel.config").read_text()
    require_kernel_config(text)
    if variant == "nvidia":
        version = capture(["file", "-b", str(staging / "vmlinuz")])
        match = re.search(r"\bversion ([0-9A-Za-z._-]+) \(", version)
        if not match:
            raise PodVMError("cannot identify NVIDIA kernel release")
        (staging / "kernel.version").write_text(match.group(1) + "\n")
        (staging / "kernel.build-version").write_text(
            (pulled / "kernel-nvidia-gpu-version").read_text().strip() + "\n")


def validate_metadata_cdi(rootfs: Path, variant: str) -> None:
    relative = "etc/cdi/podvm-metadata.yaml"
    path = rootfs / relative
    if path.is_symlink() or not path.is_file() or path.read_bytes() != (ROOT / "assets/guest" / relative).read_bytes():
        raise PodVMError(f"rootfs is missing or has stale metadata CDI asset /{relative}")
    if stat.S_IMODE(path.stat().st_mode) != 0o644:
        raise PodVMError("rootfs metadata CDI definition must have mode 0644")
    agent_path = "usr/libexec/podvm/kata-agent" if variant == "nvidia" else "usr/local/bin/kata-agent"
    agent = rootfs / agent_path
    if not agent.is_file() or not os.access(agent, os.X_OK):
        raise PodVMError(f"rootfs is missing executable /{agent_path}")
    with agent.open("rb") as stream:
        if stream.read(4) != b"\x7fELF":
            raise PodVMError(f"rootfs /{agent_path} must be the real ELF binary")
    if variant == "nvidia":
        launcher = rootfs / "usr/bin/kata-agent"
        if (not launcher.is_file() or not os.access(launcher, os.X_OK)
                or launcher.read_bytes() != (ROOT / "assets/nvidia-kata-agent").read_bytes()):
            raise PodVMError("NVIDIA rootfs requires the time synchronization agent launcher")
        if (rootfs / "etc/agent-config.toml").exists():
            raise PodVMError("NVIDIA rootfs must use command-line agent configuration")
    else:
        config = rootfs / "etc/agent-config.toml"
        if not config.is_file() or config.read_bytes() != (ROOT / "assets/guest/etc/agent-config.toml").read_bytes():
            raise PodVMError("CPU rootfs requires the CDI-enabled agent configuration")
        service = rootfs / "etc/systemd/system/kata-agent.service"
        required = ("Requires=var.mount", "After=var.mount",
                    "ExecStart=/usr/local/bin/kata-agent --config /etc/agent-config.toml")
        if not service.is_file() or not all(line in service.read_text().splitlines() for line in required):
            raise PodVMError("CPU rootfs requires direct agent startup with the CDI-enabled configuration")


def validate_time_sync(rootfs: Path, variant: str) -> None:
    resolver = rootfs / "etc/resolv.conf"
    if resolver.is_symlink() or not resolver.is_file() or resolver.stat().st_size:
        raise PodVMError("rootfs requires an empty regular /etc/resolv.conf before guest DNS setup")
    for relative in TIME_ASSETS:
        path = rootfs / relative
        if path.is_symlink() or not path.is_file() or path.read_bytes() != (ROOT / "assets/guest" / relative).read_bytes():
            raise PodVMError(f"rootfs is missing or has stale time synchronization asset /{relative}")
    source = load_json(ROOT / "assets/guest/etc/chrony/bootstrap-source.json")
    if sha256(rootfs / "etc/chrony/nts-bootstrap-ubuntu.crt") != source["sha256"]:
        raise PodVMError("Ubuntu NTS bootstrap certificate does not match its pinned source")
    for relative in TIME_BINARIES + ("usr/local/bin/podvm-time-sync",):
        if not os.access(rootfs / relative, os.X_OK):
            raise PodVMError(f"rootfs is missing time synchronization executable /{relative}")
    if not (rootfs / "etc/ssl/certs/ca-certificates.crt").is_file():
        raise PodVMError("rootfs is missing the NTS system CA bundle")
    for name in ("passwd", "group"):
        path = rootfs / "etc" / name
        if not path.is_file() or not any(line.startswith("_chrony:") for line in path.read_text().splitlines()):
            raise PodVMError(f"rootfs is missing _chrony in /etc/{name}")
    # Readiness must be created inside this boot, never supplied by an image.
    if (rootfs / "run/podvm-time/ready").exists():
        raise PodVMError("rootfs must not contain time synchronization readiness state")
    if variant == "cpu":
        relative = "etc/systemd/system/podvm-time-sync.service"
        if not (rootfs / relative).is_file() or (rootfs / relative).read_bytes() != (ROOT / "assets/guest" / relative).read_bytes():
            raise PodVMError("CPU rootfs requires the shared time synchronization service")
        target = rootfs / "etc/systemd/system/kata-containers.target"
        if not target.is_file() or "podvm-time-sync.service" not in target.read_text():
            raise PodVMError("CPU Kata target must start time synchronization")


def validate_rootfs(rootfs: Path, variant: str = "cpu", kernel_version: str | None = None) -> None:
    if variant == "nvidia":
        nvrc = rootfs / "bin/NVRC-x86_64-unknown-linux-musl"
        if not nvrc.is_file() or not os.access(nvrc, os.X_OK):
            raise PodVMError("NVIDIA rootfs is missing NVRC")
        if not (rootfs / "sbin/init").is_symlink() or (rootfs / "sbin/init").readlink().as_posix() != "/bin/NVRC-x86_64-unknown-linux-musl":
            raise PodVMError("NVIDIA rootfs must start NVRC as init")
        for relative in ("usr/bin/kata-agent", "usr/local/bin/podvm-model-mount",
                         "usr/local/bin/attestation-agent", "usr/local/bin/confidential-data-hub",
                         "usr/local/bin/api-server-rest", "bin/nvidia-ctk", "bin/nvidia-cdi-hook",
                         "bin/nvidia-smi", "bin/nvidia-persistenced", "bin/nv-fabricmanager",
                         "sbin/nvlsm", "usr/sbin/veritysetup",
                         "usr/sbin/dmsetup", "bin/mount"):
            path = rootfs / relative
            if not path.is_file() or not os.access(path, os.X_OK):
                raise PodVMError(f"NVIDIA rootfs is missing executable /{relative}")
        if not (rootfs / "run/cdi").is_dir() or not (rootfs / "lib/firmware/nvidia").is_dir():
            raise PodVMError("NVIDIA rootfs is missing CDI or GPU firmware directories")
        for relative in ("etc/kata-opa/default-policy.rego", "etc/modelwrap-build.json"):
            if not (rootfs / relative).is_file():
                raise PodVMError(f"NVIDIA rootfs is missing /{relative}")
        resolver = rootfs / "etc/resolv.conf"
        if resolver.is_symlink() or not resolver.is_file():
            raise PodVMError("NVIDIA rootfs requires a regular /etc/resolv.conf")
        modules_dir = rootfs / "lib/modules"
        if not modules_dir.is_dir():
            raise PodVMError("NVIDIA rootfs is missing kernel modules")
        modules = [p.name for p in modules_dir.iterdir() if p.is_dir()]
        if len(modules) != 1 or (kernel_version is not None and modules[0] != kernel_version):
            raise PodVMError("NVIDIA rootfs modules do not match the pinned kernel")
        nvidia_module = next((modules_dir / modules[0]).rglob("nvidia.ko*"), None)
        if nvidia_module is None:
            raise PodVMError("NVIDIA rootfs is missing the GPU kernel module")
        if kernel_version is not None:
            vermagic = capture(["modinfo", "-F", "vermagic", str(nvidia_module)])
            if vermagic.split(" ", 1)[0] != kernel_version:
                raise PodVMError("NVIDIA driver module vermagic differs from the pinned kernel")
        if not list((rootfs / "lib/x86_64-linux-gnu").glob("libnvat.so*")):
            raise PodVMError("NVIDIA rootfs is missing the NVAT attestation library")
        validate_metadata_cdi(rootfs, variant)
        validate_time_sync(rootfs, variant)
        return
    systemd = rootfs / "usr/lib/systemd/systemd"
    if not systemd.is_file() or not os.access(systemd, os.X_OK):
        raise PodVMError("mkosi rootfs is missing executable /usr/lib/systemd/systemd")
    init = rootfs / "sbin/init"
    # Ubuntu uses merged /usr. Accept its init symlink even when an absolute
    # link cannot resolve outside the guest, as Kata's rootfs check does.
    if not init.is_symlink() and not os.access(init, os.X_OK):
        raise PodVMError("mkosi rootfs is missing /sbin/init; install systemd-sysv in the guest")
    resolver = rootfs / "etc/resolv.conf"
    if resolver.is_symlink() or not resolver.is_file():
        raise PodVMError("mkosi rootfs requires a regular /etc/resolv.conf for Kata guest DNS")
    # Unmasked, a host-rewritten partition table could give the guest mounts or swap.
    gpt_auto = rootfs / "etc/systemd/system-generators/systemd-gpt-auto-generator"
    if not gpt_auto.is_symlink() or os.readlink(gpt_auto) != "/dev/null":
        raise PodVMError("mkosi rootfs must mask systemd-gpt-auto-generator with a link to /dev/null")
    for relative in REQUIRED_GUEST_FILES + ("usr/sbin/veritysetup", "usr/sbin/dmsetup", "usr/bin/mount"):
        path = rootfs / relative
        if not path.is_file() or not os.access(path, os.X_OK):
            raise PodVMError(f"mkosi rootfs is missing executable /{relative}")
    validate_metadata_cdi(rootfs, variant)
    validate_time_sync(rootfs, variant)


def build_raw_image(rootfs: Path, kata: Path, staging: Path, config: dict[str, Any],
                    variant: str = "cpu", kernel_version: str | None = None) -> None:
    validate_rootfs(rootfs, variant, kernel_version)
    image = "podvm-image-builder:" + config["sources"]["kata_containers"]["revision"][:12]
    run(["docker", "build", "--build-arg", f"BUILDER={config['build_inputs']['ubuntu_container']}",
         "-f", str(ROOT / "assets/image-builder.Dockerfile"), "-t", image, str(ROOT / "assets")])
    # Exercise the actual guest entrypoint and its loader/library dependencies.
    # This needs no guest shell, running VM, or GPU.
    agent = "/usr/bin/kata-agent" if variant == "nvidia" else "/usr/local/bin/kata-agent"
    run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "chroot",
         "-v", f"{rootfs.resolve()}:/rootfs:ro", image, "/rootfs", agent, "--version"])
    chrony_version = run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "chroot",
                          "-v", f"{rootfs.resolve()}:/rootfs:ro", image, "/rootfs",
                          "/usr/sbin/chronyd", "--version"], capture=True).stdout
    if "+NTS" not in chrony_version:
        raise PodVMError("guest Chrony must be compiled with NTS support")
    for command in (("/usr/sbin/chronyd", "-p", "-f", "/etc/chrony/chrony.conf"),
                    ("/usr/bin/chronyc", "--version"),
                    ("/bin/sh", "-n", "/usr/local/bin/podvm-time-sync"),
                    ("/usr/bin/install", "--version"), ("/usr/bin/sleep", "--version")):
        run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "chroot",
             "-v", f"{rootfs.resolve()}:/rootfs:ro", image, "/rootfs", *command])
    run(["docker", "run", "--rm", "--privileged", "-v", "/dev:/dev",
         "-v", f"{rootfs.resolve()}:/rootfs:ro",
         "-v", f"{kata.resolve()}:/kata:ro", "-v", f"{staging.resolve()}:/output",
         "-e", "MEASURED_ROOTFS=yes", "-e", "SKIP_DAX_HEADER=yes", "-e", "AGENT_INIT=no",
         "-e", "BUILD_VARIANT=local", "-e", f"USER={os.getuid()}", "-e", f"GROUP={os.getgid()}",
         image, "-f", "ext4", "-o", "/output/podvm.raw", "/rootfs"])
    verity = staging / "root_hash_local.txt"
    verity.rename(staging / "kernel_verity_params")
    params = (staging / "kernel_verity_params").read_text().strip()
    (staging / "cmdline").write_text(kata_cmdline(params, variant) + "\n")
    (staging / "kernel_params").write_text(ADDITIONAL_KERNEL_PARAMS + "\n")


def pull_oci(item: dict[str, Any], destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    run(["oras", "pull", "--output", str(destination), oci_digest_ref(item)])
    if item.get("provenance") == "digest-and-payload":
        payload = destination / "kata-static-rootfs-image-nvidia-gpu-confidential.tar.zst"
        version = destination / "rootfs-image-nvidia-gpu-confidential-version"
        if sha256(payload) != item["payload_sha256"] or sha256(version) != item["version_sha256"]:
            raise PodVMError("NVIDIA rootfs payload checksum mismatch")
        if "image-nvidia-gpu-confidential" not in version.read_text():
            raise PodVMError("NVIDIA rootfs version metadata has the wrong variant")


def extract_archive(archive: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    if archive.name.endswith(".tar.zst"):
        run(["tar", "--zstd", "-xf", str(archive), "-C", str(destination)])
    elif archive.name.endswith((".tar.xz", ".tar.gz", ".tgz", ".tar")):
        run(["tar", "-xf", str(archive), "-C", str(destination)])
    else:
        raise PodVMError(f"unsupported OCI payload: {archive}")


def only_archive(directory: Path) -> Path:
    archives = [p for p in directory.rglob("*") if p.is_file() and ".tar" in p.name]
    if len(archives) != 1:
        raise PodVMError(f"expected one archive in {directory}, found {len(archives)}")
    return archives[0]


def install_dual_attester(podvm: Path, config: dict[str, Any], temp: Path) -> None:
    tree = podvm / "resources" / "binaries-tree"
    tdx = tree / "usr" / "local" / "bin" / "attestation-agent"
    if not tdx.is_file():
        raise PodVMError("CAA did not produce the TDX attestation-agent")
    libexec = tree / "usr" / "local" / "libexec"
    libexec.mkdir(parents=True, exist_ok=True)
    shutil.move(tdx, libexec / "attestation-agent-tdx")

    pull_dir = temp / "snp-attester"
    pull_oci(config["oci"]["attestation_agent_snp"], pull_dir)
    unpack = temp / "snp-attester-unpacked"
    extract_archive(only_archive(pull_dir), unpack)
    candidates = [p for p in unpack.rglob("attestation-agent") if p.is_file()]
    if len(candidates) != 1:
        raise PodVMError("cannot locate the SEV-SNP attestation-agent payload")
    shutil.copy2(candidates[0], libexec / "attestation-agent-snp")
    shutil.copy2(ROOT / "assets" / "attestation-agent-dispatcher", tdx)
    for executable in (tdx, libexec / "attestation-agent-tdx", libexec / "attestation-agent-snp"):
        executable.chmod(executable.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def install_firmware(staging: Path, config: dict[str, Any], temp: Path) -> None:
    firmware_dir = staging / "firmware"
    firmware_dir.mkdir(parents=True, exist_ok=True)
    for key, output_name, names in (
        ("ovmf_tdx", "OVMF.inteltdx.fd", ("OVMF.inteltdx.fd",)),
        ("ovmf_snp", "AMDSEV.fd", ("AMDSEV.fd", "OVMF.fd")),
    ):
        pulled = temp / key
        unpacked = temp / f"{key}-unpacked"
        pull_oci(config["oci"][key], pulled)
        extract_archive(only_archive(pulled), unpacked)
        candidates = [p for p in unpacked.rglob("*") if p.is_file() and p.name in names]
        if len(candidates) != 1:
            raise PodVMError(f"cannot uniquely locate firmware for {key}")
        shutil.copy2(candidates[0], firmware_dir / output_name)


def prepare_nvidia_overlay(podvm: Path, rootfs: Path, work: Path) -> Path:
    overlay = work / "nvidia-overlay"
    tree = podvm / "resources/binaries-tree"
    replacements = {
        "usr/bin/kata-agent": ROOT / "assets/nvidia-kata-agent",
        "usr/libexec/podvm/kata-agent": tree / "usr/local/bin/kata-agent",
        "etc/cdi/podvm-metadata.yaml": tree / "etc/cdi/podvm-metadata.yaml",
        "usr/local/bin/podvm-model-mount": tree / "usr/local/bin/podvm-model-mount",
        "etc/modelwrap-build.json": tree / "etc/modelwrap-build.json",
        "etc/kata-opa/default-policy.rego": rootfs / "etc/kata-opa/default-policy.rego",
        "etc/os-release": rootfs / "etc/os-release",
        "usr/sbin/veritysetup": rootfs / "usr/sbin/veritysetup",
        "usr/sbin/dmsetup": rootfs / "usr/sbin/dmsetup",
        "bin/mount": rootfs / "usr/bin/mount",
        "bin/sh": rootfs / "usr/bin/dash",
        "etc/ssl/certs/ca-certificates.crt": rootfs / "etc/ssl/certs/ca-certificates.crt",
    }
    replacements.update({relative: rootfs / relative for relative in TIME_ASSETS + TIME_BINARIES})
    for relative, source in replacements.items():
        if not source.is_file():
            raise PodVMError(f"NVIDIA overlay source is missing {source}")
        target = overlay / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    with (overlay / "etc/os-release").open("a") as stream:
        stream.write("PODVM_VARIANT=nvidia\n")

    # The minimal NVRC image need not have an account database. Merge just the
    # daemon account during composition, preserving NVIDIA's existing users.
    for name in ("passwd", "group"):
        entries = [line for line in (rootfs / "etc" / name).read_text().splitlines()
                   if line.startswith("_chrony:")]
        if len(entries) != 1:
            raise PodVMError(f"Ubuntu guest must supply exactly one _chrony {name} entry")
        (overlay / "etc" / name).write_text(entries[0] + "\n")

    # Pull the exact shared-library closure of the PodVM agent and helper tools
    # from the pinned Ubuntu guest. The overlay is copied without clobbering
    # NVIDIA's own libraries when the upstream rootfs already supplies one.
    library_dirs = ("usr/lib/x86_64-linux-gnu", "lib/x86_64-linux-gnu",
                    "usr/lib", "lib", "lib64")
    visited: set[str] = set()

    def dependencies(path: Path) -> list[str]:
        output = capture(["readelf", "-d", str(path)])
        return re.findall(r"Shared library: \[([^]]+)\]", output)

    def include(name: str) -> None:
        if name in visited:
            return
        visited.add(name)
        source = next((rootfs / directory / name for directory in library_dirs
                       if (rootfs / directory / name).is_file()), None)
        if source is None:
            raise PodVMError(f"NVIDIA model-mount dependency is missing from Ubuntu guest: {name}")
        target = overlay / "lib/x86_64-linux-gnu" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        for dependency in dependencies(source):
            include(dependency)

    for relative in ("usr/libexec/podvm/kata-agent", "usr/sbin/veritysetup", "usr/sbin/dmsetup", "bin/mount", "bin/sh") + TIME_BINARIES:
        for dependency in dependencies(overlay / relative):
            include(dependency)
    return overlay


def compose_nvidia_rootfs(podvm: Path, config: dict[str, Any], work: Path,
                          staging: Path) -> Path:
    pulled = work / "nvidia-rootfs-oci"
    unpacked = work / "nvidia-rootfs-unpacked"
    pull_oci(config["oci"]["nvidia_rootfs"], pulled)
    extract_archive(only_archive(pulled), unpacked)
    images = [p for p in unpacked.rglob("*.image") if p.is_file() and not p.is_symlink()]
    if len(images) != 1:
        raise PodVMError("cannot uniquely locate pinned NVIDIA rootfs image")
    overlay = prepare_nvidia_overlay(podvm, podvm / "build/system", work)
    destination = work / "nvidia-rootfs"
    destination.mkdir()
    image = "podvm-image-builder:" + config["sources"]["kata_containers"]["revision"][:12]
    run(["docker", "build", "--build-arg", f"BUILDER={config['build_inputs']['ubuntu_container']}",
         "-f", str(ROOT / "assets/image-builder.Dockerfile"), "-t", image, str(ROOT / "assets")])
    try:
        run(["docker", "run", "--rm", "--privileged", "--entrypoint", "/bin/bash",
             "-v", "/dev:/dev", "-v", f"{images[0].resolve()}:/upstream.image:ro",
             "-v", f"{overlay.resolve()}:/overlay:ro", "-v", f"{destination.resolve()}:/output",
             "-v", f"{(ROOT / 'assets/image-builder-loop.sh').resolve()}:/loop.sh:ro",
             "-v", f"{(ROOT / 'assets/compose-nvidia-rootfs.sh').resolve()}:/compose.sh:ro",
             image, "/compose.sh"])
        validate_rootfs(destination, "nvidia", (staging / "kernel.version").read_text().strip())
    except Exception:
        clean_nvidia_rootfs(destination, config, work)
        raise
    return destination


def clean_nvidia_rootfs(rootfs: Path, config: dict[str, Any], allowed_root: Path) -> None:
    if rootfs.is_symlink():
        raise PodVMError(f"refusing to clean NVIDIA rootfs through a symlink: {rootfs}")
    if not rootfs.exists():
        return
    if not rootfs.is_dir():
        raise PodVMError(f"NVIDIA rootfs is not a directory: {rootfs}")
    resolved, root = rootfs.resolve(), allowed_root.resolve()
    if resolved == root or root not in resolved.parents:
        raise PodVMError(f"refusing to clean NVIDIA rootfs outside {root}: {resolved}")
    image = "podvm-image-builder:" + config["sources"]["kata_containers"]["revision"][:12]
    run(["docker", "run", "--rm", "--privileged", "--entrypoint", "find",
         "-v", f"{resolved}:/output", image,
         "/output", "-mindepth", "1", "-depth", "-delete"])
    resolved.rmdir()


def build(args: argparse.Namespace, config: dict[str, Any], profiles: dict[str, Any]) -> None:
    variant = variant_of(args)
    profiles = select_profiles(profiles, variant)
    identity = guest_identity(args.release_version, git_revision(args.source_revision))
    for tool in ("git", "docker", "oras", "tar"):
        require_tool(tool)
    verify_oci(config, provenance=True, variant=variant)
    work, staging = args.work_dir.resolve(), args.staging_dir.resolve()
    workspace = args.workspace.resolve()
    if work == workspace or workspace not in work.parents:
        raise PodVMError(f"refusing to remove unsafe work path: {work}")
    if variant == "nvidia" and (work / "nvidia-rootfs").exists():
        clean_nvidia_rootfs(work / "nvidia-rootfs", config, work)
    safe_clean(work, args.workspace)
    safe_clean(staging, args.workspace)
    caa, kata = work / "cloud-api-adaptor", work / "kata-containers"
    clone_exact(config["sources"]["cloud_api_adaptor"], caa)
    clone_exact(config["sources"]["kata_containers"], kata)
    patch_image_builder(kata)
    patch_agent(kata)
    cache_dir = workspace / ".work" / "mkosi-cache"
    cache_key = patch_caa(caa, config, cache_dir)
    podvm = caa / "src/cloud-api-adaptor/podvm"
    configure_guest_identity(podvm, identity)
    env = {"ARCH": "x86_64", "TEE_PLATFORM": "tdx", "VERIFY_PROVENANCE": "yes",
           "MKOSI_VERSION": config["sources"]["mkosi"]["revision"],
           "IMAGE_VERSION": identity["IMAGE_VERSION"]}
    run(["make", "podvm-binaries"], cwd=podvm, env=env)
    if variant == "cpu":
        install_dual_attester(podvm, config, work / "oci")
    install_local_guest(podvm, kata)
    build_model_components(kata, podvm / "resources/binaries-tree", config, work)
    run(["make", "image"], cwd=podvm, env=env)
    exported_cache = podvm / "build/.mkosi-cache"
    if exported_cache.is_dir():
        store_mkosi_cache(exported_cache, cache_dir, cache_key, args.workspace)
    rootfs = podvm / "build/system"
    validate_guest_identity(rootfs, identity)
    if variant == "nvidia":
        install_kernel(staging, config, work / "oci", variant)
        rootfs = compose_nvidia_rootfs(podvm, config, work, staging)
        try:
            validate_guest_identity(rootfs, identity)
            build_raw_image(rootfs, kata, staging, config, variant,
                            (staging / "kernel.version").read_text().strip())
        finally:
            clean_nvidia_rootfs(rootfs, config, work)
    else:
        build_raw_image(rootfs, kata, staging, config)
        install_kernel(staging, config, work / "oci")
    install_firmware(staging, config, work / "oci")
    inputs = {**locked_inputs(config, variant),
              "local_assets": local_asset_hashes(variant), "guest_identity": identity}
    if variant == "nvidia":
        inputs["variant"] = "nvidia"
    dump_json(staging / "inputs.json", inputs)
    write_kata_examples(staging, profiles, variant)
    validate_staging(staging, variant)
    verify_oci(config, provenance=False, variant=variant)
    log(f"PodVM staged at {staging}")


def locked_inputs(config: dict[str, Any], variant: str = "cpu") -> dict[str, Any]:
    oci = config["oci"] if variant == "nvidia" else {
        name: item for name, item in config["oci"].items() if not name.startswith("nvidia_")}
    return {"platform": config["platform"], "build_inputs": config["build_inputs"],
            "sources": config["sources"], "oci": oci}


def local_asset_hashes(variant: str = "cpu") -> dict[str, str]:
    # Importing smoke helpers during tests creates interpreter-specific cache
    # files. They are not build inputs and do not exist in a fresh CI job.
    return {p.relative_to(ROOT).as_posix(): sha256(p)
            for p in sorted((ROOT / "assets").rglob("*"))
            if p.is_file() and (variant == "nvidia" or p.name != "compose-nvidia-rootfs.sh")
            and "__pycache__" not in p.relative_to(ROOT / "assets").parts
            and p.suffix not in (".pyc", ".pyo")}


def tdx_tool_provenance(config: dict[str, Any]) -> dict[str, Any]:
    return {"source": config["sources"]["tdx_measure"],
            "patch_sha256": sha256(ROOT / "assets/patches/tdx-measure-no-initrd.patch"),
            "numa_patch_sha256": sha256(ROOT / "assets/patches/tdx-measure-numa.patch"),
            "kata_launch_patch_sha256": sha256(ROOT / "assets/patches/tdx-measure-kata-launch.patch"),
            "kata_events_patch_sha256": sha256(ROOT / "assets/patches/tdx-measure-kata-events.patch"),
            "builder": config["build_inputs"]["rust_container"],
            "qemu_source": config["sources"]["qemu"]}


def install_tools(args: argparse.Namespace, config: dict[str, Any], profiles: dict[str, Any]) -> None:
    del profiles
    require_tool("docker")
    destination = ROOT / ".work/bin"
    destination.mkdir(parents=True, exist_ok=True)
    source = ROOT / ".work/tools/tdx-source"
    if source.exists():
        shutil.rmtree(source)
    clone_exact(config["sources"]["tdx_measure"], source)
    run(["git", "apply", str(ROOT / "assets/patches/tdx-measure-no-initrd.patch")], cwd=source)
    run(["git", "apply", str(ROOT / "assets/patches/tdx-measure-numa.patch")], cwd=source)
    run(["git", "apply", str(ROOT / "assets/patches/tdx-measure-kata-launch.patch")], cwd=source)
    run(["git", "apply", str(ROOT / "assets/patches/tdx-measure-kata-events.patch")], cwd=source)
    command = ["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}",
               "-e", "CARGO_HOME=/src/.cargo", "-v", f"{source}:/src", "-w", "/src",
               config["build_inputs"]["rust_container"], "bash", "-euc",
               "cargo test --locked --lib && cargo build --locked --release --manifest-path cli/Cargo.toml"]
    run(command)
    binary = destination / "tdx-measure"
    shutil.copy2(source / "cli/target/release/tdx-measure", binary)
    binary.chmod(0o755)
    dump_json(destination / "tdx-measure.provenance.json",
              {**tdx_tool_provenance(config), "binary_sha256": sha256(binary)})
    artifact = config["sources"]["sev_snp_measure"]["artifact"]
    wheel = destination / artifact["url"].rsplit("/", 1)[-1]
    run(["curl", "--fail", "--location", "--retry", "3", "--output", str(wheel), artifact["url"]])
    if sha256(wheel) != artifact["sha256"]:
        raise PodVMError("SEV-SNP measurement wheel checksum mismatch")
    venv = ROOT / ".work/tools/sev-snp-measure"
    run([sys.executable, "-m", "venv", str(venv)])
    run([str(venv / "bin/python"), "-m", "pip", "install", str(wheel)])
    link = destination / "sev-snp-measure"
    link.unlink(missing_ok=True)
    link.symlink_to(venv / "bin/sev-snp-measure")
    wheel.unlink()


def measurement_fingerprint(staging: Path, config: dict[str, Any], profiles: dict[str, Any],
                            variant: str = "cpu") -> str:
    profiles = select_profiles(profiles, variant)
    files = ("podvm.raw", "vmlinuz", "kernel.config", "kernel_verity_params", "kernel_params",
             "cmdline", "firmware/AMDSEV.fd", "firmware/OVMF.inteltdx.fd", "inputs.json")
    if variant == "nvidia":
        files += ("kernel.version", "kernel.build-version")
    data = {"files": {name: sha256(staging / name) for name in files},
            "config": locked_inputs(config, variant), "profiles": profiles,
            "assets": local_asset_hashes(variant)}
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def validate_build_inputs(staging: Path, config: dict[str, Any], variant: str = "cpu") -> dict[str, str]:
    inputs = load_json(staging / "inputs.json")
    identity = require_exact_keys(inputs.get("guest_identity"),
        {"IMAGE_ID", "IMAGE_VERSION", "PODVM_SOURCE_REVISION"}, "staged guest identity; rebuild if missing")
    if identity != guest_identity(identity["IMAGE_VERSION"], identity["PODVM_SOURCE_REVISION"]):
        raise PodVMError("invalid staged guest identity; rebuild")
    expected = locked_inputs(config, variant)
    expected["local_assets"] = local_asset_hashes(variant)
    expected["guest_identity"] = identity
    if variant == "nvidia":
        expected["variant"] = "nvidia"
    if inputs != expected:
        raise PodVMError("staged build provenance does not match current locked inputs/assets; rebuild")
    return identity


def kata_annotations(staging: Path, profile: dict[str, Any], tee: str, base: str) -> dict[str, str]:
    prefix = "io.katacontainers.config.hypervisor."
    firmware = "OVMF.inteltdx.fd" if tee == "tdx" else "AMDSEV.fd"
    memory = int(profile["memory"][:-1]) * (1024 if profile["memory"].endswith("G") else 1)
    return {prefix + key: str(value) for key, value in {
        "kernel": f"{base}/vmlinuz", "image": f"{base}/podvm.raw",
        "firmware": f"{base}/firmware/{firmware}",
        "kernel_verity_params": (staging / "kernel_verity_params").read_text().strip(),
        "kernel_params": (staging / "kernel_params").read_text().strip(),
        "default_vcpus": profile["cpus"], "default_max_vcpus": profile["cpus"],
        "default_memory": memory,
    }.items()}


# Declaring the profile's shape as limits is the intuitive fix and the wrong one.
KATA_SIZING_NOTE = (
    "# The default_vcpus/default_memory annotations set the measured VM size. Do not add\n"
    "# container CPU or memory limits: with static_sandbox_resource_mgmt Kata adds them on\n"
    "# top, which boots a larger VM with different launch measurements.\n"
)


def write_kata_examples(staging: Path, profiles: dict[str, Any], variant: str = "cpu") -> None:
    profiles = select_profiles(profiles, variant)
    destination = staging / "kata"
    if destination.exists():
        shutil.rmtree(destination)
    destination.mkdir()
    shutil.copy2(ROOT / "assets/model-mounts.example.toml", destination / "model-mounts.example.toml")
    shutil.copy2(ROOT / "assets/model-block-policy.example.json", destination / "model-block-policy.example.json")
    shutil.copy2(ROOT / "assets/metadata-container.example.yaml", destination / "metadata-container.example.yaml")
    nvidia = variant == "nvidia"
    for name, profile in profiles["profiles"].items():
        for tee in ("tdx", "snp"):
            limits = {}
            if nvidia:
                limits["nvidia.com/pgpu"] = profile["gpu"]["count"]
                if profile["gpu"]["nvswitch_count"]:
                    limits["nvidia.com/nvswitch"] = profile["gpu"]["nvswitch_count"]
            document = {"apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": f"podvm-{tee}-{name}", "annotations":
                    kata_annotations(staging, profile, tee, "/opt/podvm-nvidia" if nvidia else "/opt/podvm")},
                "spec": {"runtimeClassName": f"kata-qemu-nvidia-gpu-{tee}" if nvidia else f"kata-qemu-{tee}", "containers":
                    [{"name": "pause", "image": "registry.k8s.io/pause:3.9",
                      **({"resources": {"limits": limits}} if nvidia else {})}]}}
            (destination / f"pod-{tee}-{name}.yaml").write_text(
                KATA_SIZING_NOTE + yaml.safe_dump(document, sort_keys=False))
    if nvidia:
        (destination / "README.md").write_text(
            "# NVIDIA deployment examples\n\n"
            "These examples require the stock NVIDIA Kata RuntimeClasses, NVIDIA GPU Operator "
            "sandbox device plugin, VFIO ownership, and a host in confidential GPU mode. "
            "The default nvidia.com/pgpu alias does not select a GPU model. On heterogeneous "
            "clusters configure model-specific plugin resources and replace the resource name "
            "in each example. For HGX Hopper, set nvidia.com/cc.mode=ppcie and allocate all "
            "eight GPUs and four NVSwitches. PCIe NVLink-bridged H100 requires all eight GPUs. "
            "HGX Blackwell requires all eight GPUs. "
            "Every GPU profile publishes SEV-SNP measurements; GPU profiles with a recorded "
            "tdx_topology also publish TDX measurements (RTMR0 hashes the guest PCIe root ports "
            "and 64-bit BAR window). CPU launch measurements do not attest GPU identity or CC mode.\n"
        )
    (destination / "configuration.toml.fragment").write_text(
        '[hypervisor.qemu]\n'
        'enable_annotations = ["kernel", "image", "firmware", "cc_init_data", "kernel_verity_params", "kernel_params", '
        '"default_vcpus", "default_max_vcpus", "default_memory", "machine_type", "cold_plug_vfio"]\n'
        'disable_image_nvdimm = true\nrootfs_type = "ext4"\n'
        'disable_guest_selinux = true\nenable_debug = false\n'
        f'kernel_params = "{NVIDIA_CONFIG_KERNEL_PARAMS if nvidia else ""}"\n'
        'initrd = ""\nblock_device_driver = "virtio-scsi"\n'
        '[runtime]\nstatic_sandbox_resource_mgmt = true\n')


def measurement_value(value: Any, label: str) -> str:
    if isinstance(value, list) and all(isinstance(item, int) and 0 <= item <= 255 for item in value):
        result = bytes(value).hex()
    elif isinstance(value, str):
        result = value.lower().removeprefix("0x")
    else:
        raise PodVMError(f"unexpected {label} encoding from measurement tool")
    if not HEX384.fullmatch(result):
        raise PodVMError(f"{label} must be a 48-byte SHA-384 value, got {result!r}")
    return result


def tdx_metadata(staging: Path, profiles: dict[str, Any], profile_id: str,
                 processor: str) -> dict[str, Any]:
    tdx = profiles["tdx"]
    profile = resolved_profile(profiles, profile_id, "tdx")
    qemu = tdx["qemu"]
    raw = profiles["profiles"][profile_id]
    topology = raw.get("tdx_topology")
    kata = {}
    if "gpu" not in raw or (topology and "launch" in topology):
        launch = tdx_launch(tdx["kata_launch"], profile, topology)
        qemu_metadata = {
            # TDX forces SMM and the PIC off; both are visible in the FADT and MADT.
            "machine": launch["machine"] + ",smm=off,pic=off",
            "cpu": qemu["cpu"], "accel": qemu["accel"], "smp": launch["smp"],
            "globals": launch["globals"], "objects": launch["objects"],
            "netdevs": launch["netdevs"], "numa": launch["numa"],
            "devices": launch["devices"], "fw_cfg": launch["fw_cfg"],
        }
        if "pci_hole64" in launch:
            qemu_metadata["pci_hole64_start"] = launch["pci_hole64"]["start"]
            qemu_metadata["pci_hole64_end"] = launch["pci_hole64"]["end"]
        # Kata's firmware event model, fed by QEMU's own blobs dumped beside the ACPI tables.
        kata = {"kata": True, "rsdp": "acpi_tables.bin.rsdp", "table_loader": "acpi_tables.bin.loader",
                "smbios": "acpi_tables.bin.smbios",
                "smbios_processor_id": resolved_profile(profiles, profile_id, "tdx", processor)["smbios_processor_id"]}
    else:
        # A GPU profile whose tdx_topology omits launch: generic lists plus its topology.
        qemu_metadata = {
            "machine": qemu["measurement_machine"],
            "cpu": qemu["cpu"],
            "accel": qemu["accel"],
            "globals": topology["qemu_globals"] if topology else [],
            "objects": qemu["measurement_objects"] + (topology["objects"] if topology else []),
            "netdevs": qemu["measurement_netdevs"],
            "devices": tdx_measurement_devices(qemu, topology),
            "fw_cfg": topology["fw_cfg"] if topology else [],
        }
        if topology:
            qemu_metadata["numa"] = topology["numa"]
    return {
        "boot_config": {
            "cpus": profile["cpus"],
            "memory": profile["memory"],
            "bios": "../../../../firmware/OVMF.inteltdx.fd",
            "acpi_tables": "acpi_tables.bin",
            "rsdp": None,
            "table_loader": None,
            **kata,
            "boot_order": None,
            "path_boot_xxxx": None,
            "qemu": qemu_metadata,
        },
        "direct": {
            "kernel": "../../../../vmlinuz",
            "initrd": None,
            "cmdline": (staging / "cmdline").read_text().strip(),
        },
    }


def run_tdx(
    metadata: Path,
    tdx: dict[str, Any],
    create_acpi: bool,
    output: Path,
    config: dict[str, Any] | None = None,
    qemu_source_version: str | None = None,
) -> dict[str, str]:
    tool = os.environ.get("TDX_MEASURE", str(ROOT / ".work/bin/tdx-measure"))
    require_tool(tool)
    binary = Path(shutil.which(tool) or tool).resolve()
    provenance = load_json(binary.with_name(binary.name + ".provenance.json"))
    if provenance.get("binary_sha256") != sha256(binary):
        raise PodVMError("TDX tool binary does not match its recorded provenance")
    expected = tdx_tool_provenance(config if config is not None else load_yaml(DEFAULT_CONFIG))
    if {k: v for k, v in provenance.items() if k != "binary_sha256"} != expected:
        raise PodVMError("TDX tool provenance does not match the pinned no-initrd patch")
    command = [tool, str(metadata), "--json-file", str(output)]
    if create_acpi:
        command.extend(["--create-acpi-tables", tdx["acpi_distribution"],
                        qemu_source_version or tdx["qemu_source_version"]])
        # ARC's runner and Docker sidecar share the workspace, but not /tmp.
        # The tool bind-mounts its temporary output directory into Docker;
        # keep it beside the metadata so both containers see the same files.
        with tempfile.TemporaryDirectory(prefix=".tdx-acpi-", dir=metadata.resolve().parent) as temporary:
            run(command, env={"TMPDIR": temporary})
    else:
        run(command)
    raw = load_json(output)
    return {
        "mr_td": measurement_value(raw.get("mrtd"), "mr_td"),
        "rtmr_0": measurement_value(raw.get("rtmr0"), "rtmr_0"),
        "rtmr_1": measurement_value(raw.get("rtmr1"), "rtmr_1"),
        "rtmr_2": measurement_value(raw.get("rtmr2"), "rtmr_2"),
    }


def run_snp(staging: Path, profile: dict[str, Any]) -> str:
    tool = os.environ.get("SEV_SNP_MEASURE", str(ROOT / ".work/bin/sev-snp-measure"))
    require_tool(tool)
    output = capture(
        [
            tool,
            "--mode",
            "snp",
            f"--vcpus={profile['cpus']}",
            f"--vcpu-type={profile['vcpu_type']}",
            f"--vmm-type={profile['vmm_type']}",
            f"--ovmf={staging / 'firmware' / 'AMDSEV.fd'}",
            f"--kernel={staging / 'vmlinuz'}",
            f"--append={(staging / 'cmdline').read_text().strip()}",
            f"--guest-features={profile['guest_features']}",
            "--output-format=hex",
        ]
    )
    matches = re.findall(r"(?<![0-9a-fA-F])([0-9a-fA-F]{96})(?![0-9a-fA-F])", output)
    if len(matches) != 1:
        raise PodVMError(f"could not parse SEV-SNP measurement from: {output}")
    return measurement_value(matches[0], "snp_launch_measurement")


def bool_qemu(value: bool) -> str:
    return "true" if value else "false"


def on_off_qemu(value: bool) -> str:
    return "on" if value else "off"


def snp_runtime_objects(profiles: dict[str, Any], profile_id: str) -> list[str]:
    snp = profiles["sev"]
    profile = profiles["profiles"][profile_id]
    backend = snp["qemu"]["memory_backend"]
    guest = snp["qemu"]["guest"]
    return [
        (
            f"memory-backend-memfd,id={backend['id']},size={profile['memory']},"
            f"share={bool_qemu(backend['share'])},prealloc={bool_qemu(backend['prealloc'])}"
        ),
        (
            f"sev-snp-guest,id={guest['id']},cbitpos={guest['cbitpos']},"
            f"reduced-phys-bits={guest['reduced_phys_bits']},"
            f"kernel-hashes={on_off_qemu(guest['kernel_hashes'])}"
        ),
    ]


def resolved_configuration(
    staging: Path, profiles: dict[str, Any], tee: str, profile_id: str,
    cpu_model: str | None = None,
) -> dict[str, Any]:
    cmdline = (staging / "cmdline").read_text().strip()
    profile = resolved_profile(profiles, profile_id, tee, cpu_model)
    if tee == "tdx":
        tdx = profiles["tdx"]
        qemu = tdx["qemu"]
        raw = profiles["profiles"][profile_id]
        topology = raw.get("tdx_topology")
        if "gpu" not in raw or (topology and "launch" in topology):
            launch = tdx_launch(tdx["kata_launch"], profile, topology)
            qemu_version = launch.get("qemu_source_version", tdx["qemu_source_version"])
            qemu_config = {
                "machine": launch["machine"] + ",confidential-guest-support=tdx",
                "cpu": qemu["cpu"],
                "accel": qemu["accel"],
                "objects": launch["objects"] + qemu["runtime_objects"],
                "netdevs": launch["netdevs"],
                "devices": launch["devices"],
            }
            runtime_class = "kata-qemu-nvidia-gpu-tdx" if "gpu" in raw else "kata-qemu-tdx"
            synthetic_clause = ", synthetic PCI BAR devices in place of VFIO endpoints," if topology else ""
            note = (
                f"Reference for the Kata {runtime_class} launch of this profile "
                f"(-smp {launch['smp']}), not for the standalone launcher. "
                "RTMR0 holds only on a host CPU that reports this smbios_processor_id "
                "(CPUID.1 EAX and EDX as seen in the TD) and "
                "for a sandbox of exactly this vCPU count and memory: set "
                "default_vcpus and default_memory to the profile and no container CPU or "
                "memory limits, which Kata's static sizing adds on top. "
                "ACPI generation uses null block backends for the root and Init-Data disks, "
                "a null console backend, a hubport network backend, a fixed vsock CID and "
                f"no virtio-net option ROM{synthetic_clause} and omits the tdx-guest object so it can run on "
                "a non-TDX KVM host with SMM and the PIC off as TDX forces them. "
                "These substitutions leave the measured firmware tables unchanged."
            )
        else:
            assert topology is not None
            qemu_version = tdx["qemu_source_version"]
            qemu_config = {
                "machine": qemu["runtime_machine"],
                "cpu": qemu["cpu"],
                "accel": qemu["accel"],
                "objects": topology["objects"] + qemu["runtime_objects"],
                "netdevs": qemu["netdevs"],
                "devices": qemu["runtime_devices"] + topology["bridges"] + topology["synthetic_devices"],
            }
            note = (
                "Reference for the recorded offline GPU TDX topology. "
                "ACPI generation uses a null block backend for the root disk, a null console "
                "backend, a hubport network backend, no virtio-net option ROM, and synthetic "
                "PCI BAR devices in place of VFIO endpoints, and omits the tdx-guest object "
                "so it can run on a non-TDX KVM host."
            )
        return {
            **profile,
            "acpi_distribution": tdx["acpi_distribution"],
            "qemu_source_version": qemu_version,
            "mode": "direct",
            "firmware": "firmware/OVMF.inteltdx.fd",
            "kernel": "vmlinuz",
            "initrd": None,
            "cmdline": cmdline,
            "disk": "podvm.raw",
            "qemu": qemu_config,
            "measurement_note": note,
        }
    snp = profiles["sev"]
    qemu = snp["qemu"]
    return {
        **profile,
        "mode": "direct",
        "firmware": "firmware/AMDSEV.fd",
        "kernel": "vmlinuz",
        "initrd": None,
        "cmdline": cmdline,
        "disk": "podvm.raw",
        "qemu": {
            "machine": qemu["machine"],
            "cpu": profile["vcpu_type"],
            "objects": snp_runtime_objects(profiles, profile_id),
            "netdevs": qemu["netdevs"],
            "devices": qemu["runtime_devices"],
        },
    }


def measure(
    args: argparse.Namespace, config: dict[str, Any], profiles: dict[str, Any]
) -> None:
    variant = variant_of(args)
    profiles = select_profiles(profiles, variant)
    staging = args.staging_dir.resolve()
    validate_staging(staging, variant)
    launch = staging / "launch"
    validate_build_inputs(staging, config, variant)
    if launch.exists():
        shutil.rmtree(launch)
    launch.mkdir()
    measurements = {}
    for profile_id in sorted(profiles["profiles"]):
        spec = profiles["profiles"][profile_id]
        entry: dict[str, Any] = {"sev": {}}
        if has_tdx_measurement(spec):
            entry["tdx"] = {}
            topology = spec.get("tdx_topology")
            qemu_version = (topology["launch"]["qemu_source_version"]
                            if topology and "launch" in topology else None)
        # One record per host CPU; only RTMR0 differs.
        for processor in tdx_processors(profiles, profile_id) if "tdx" in entry else []:
            profile_dir = launch / "tdx" / profile_id / processor
            metadata = profile_dir / "metadata.json"
            dump_json(metadata, tdx_metadata(staging, profiles, profile_id, processor))
            first_output = profile_dir / "raw-1.json"
            second_output = profile_dir / "raw-2.json"
            first = run_tdx(metadata, profiles["tdx"], True, first_output,
                            config=config, qemu_source_version=qemu_version)
            second = run_tdx(metadata, profiles["tdx"], False, second_output, config=config)
            if first != second:
                raise PodVMError(
                    f"TDX profile {profile_id}/{processor} produced nondeterministic measurements")
            first_output.unlink()
            second_output.unlink()
            entry["tdx"][processor] = first
        for model in sorted(snp_settings(profiles, profile_id)["vcpu_types"]):
            profile = resolved_profile(profiles, profile_id, "sev", model)
            configuration = resolved_configuration(staging, profiles, "sev", profile_id, model)
            dump_json(launch / "sev" / profile_id / f"{model}.json", configuration)
            first = run_snp(staging, profile)
            second = run_snp(staging, profile)
            if first != second:
                raise PodVMError(
                    f"SEV-SNP profile {profile_id}/{model} produced nondeterministic measurements"
                )
            entry["sev"][model] = first
        measurements[profile_id] = entry
    dump_json(
        args.raw_measurements,
        {
            "variant": variant,
            "fingerprint": measurement_fingerprint(staging, config, profiles, variant),
            "profiles": measurements,
            "tools": {
                "tdx_measure": tdx_tool_provenance(config),
                "sev_snp_measure": config["sources"]["sev_snp_measure"],
            },
        },
    )
    log(f"measurements written to {args.raw_measurements}")


def validate_staging(staging: Path, variant: str = "cpu") -> None:
    required = (
        "podvm.raw",
        "vmlinuz",
        "kernel.config",
        "kernel_verity_params",
        "kernel_params",
        "cmdline",
        "firmware/OVMF.inteltdx.fd",
        "firmware/AMDSEV.fd",
        "inputs.json",
    )
    if variant == "nvidia":
        required += ("kernel.version", "kernel.build-version")
    for relative in required:
        path = staging / relative
        if not path.is_file() or path.stat().st_size == 0:
            raise PodVMError(f"staging tree is missing {relative}")
    expected = kata_cmdline((staging / "kernel_verity_params").read_text(), variant)
    if (staging / "cmdline").read_text().strip() != expected:
        raise PodVMError("staged command line does not match Kata verity parameters")
    if (staging / "kernel_params").read_text().strip() != ADDITIONAL_KERNEL_PARAMS:
        raise PodVMError("additional kernel parameters do not match the measured command line")
    if (staging / "initrd.img").exists():
        raise PodVMError("obsolete initrd in raw disk staging tree")


def smoke_config() -> str:
    return '''[hypervisor.qemu]
path = "/opt/kata/bin/qemu-system-x86_64"
kernel = "/podvm/vmlinuz"
image = "/podvm/podvm.raw"
initrd = ""
rootfs_type = "ext4"
machine_type = "q35"
enable_debug = true
default_vcpus = 2
default_maxvcpus = 2
default_memory = 2048
default_bridges = 1
block_device_driver = "virtio-scsi"
# The isolated harness supplies a temporary rootfs block device and read-only model devices.
disable_block_device_use = false
disable_image_nvdimm = true
disable_guest_selinux = true
shared_fs = "none"
enable_annotations = ["kernel", "image", "cc_init_data", "kernel_verity_params", "kernel_params", "default_vcpus", "default_max_vcpus", "default_memory"]
[agent.kata]
launch_process_timeout = 6
[runtime]
enable_debug = true
# The pinned Go shim replaces its default timeout with zero when omitted.
create_container_timeout = 60
internetworking_model = "tcfilter"
# tcfilter requires networking enabled to attach the supplied OCI namespace.
disable_new_netns = false
static_sandbox_resource_mgmt = true
'''


def save_smoke_diagnostics(work: Path, destination: Path, stdout: str, stderr: str,
                           timed_out: bool) -> tuple[str, str]:
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "stdout.log").write_text(stdout)
    (destination / "stderr.log").write_text(stderr)
    for source in (work / "runtime.log", work / "syslog.log", work / "configuration.toml",
                   work / "fixture/config.json"):
        if source.exists():
            shutil.copy2(source, destination / source.name)
    runtime = (work / "runtime.log").read_text(errors="replace") if (work / "runtime.log").exists() else ""
    syslog = (work / "syslog.log").read_text(errors="replace") if (work / "syslog.log").exists() else ""
    # The shim's console watcher logs guest output as a quoted vmconsole field.
    # Prefer containerd's log: syslog duplicates it and may truncate long lines.
    console = []
    for source in (runtime, syslog):
        for line in source.splitlines():
            match = re.search(r'\bvmconsole=("(?:\\.|[^"\\])*"|\S+)', line)
            if match:
                value = match[1]
                try:
                    value = json.loads(value)
                except ValueError:
                    pass
                console.append(str(value))
        if console:
            break
    guest = "\n".join(console)
    (destination / "guest-console.log").write_text(guest + ("\n" if guest else ""))
    status = "timed out\n" if timed_out else ""
    output = status + stdout + stderr + runtime + syslog
    (destination / "combined.log").write_text(output)
    detail = f"Full smoke diagnostics: {destination}\n"
    hypervisor_errors = [line for line in (runtime or syslog).splitlines()
                         if re.search(r"\blevel=(?:error|fatal)\b", line)
                         and re.search(r"\bsource=virtcontainers/hypervisor(?:\s|/)", line)]
    if hypervisor_errors:
        # QEMU can fail before producing guest output. Keep its first errors
        # visible even when the shim timeout and cleanup fill the log tail.
        detail += "Hypervisor errors:\n" + "\n".join(hypervisor_errors)[:4000] + "\n"
    detail += "Guest console:\n" + (guest[-12000:] if guest else "No guest console output captured.")
    detail += "\nContainer output:\n" + (status + stdout + stderr)[-3000:]
    detail += "\nRuntime log tail:\n" + (runtime or syslog)[-3000:]
    return output, detail


def smoke_network_policy() -> dict[str, Any]:
    """Smoke network policy, chosen so the verifier sees every program shape.

    Only `egress-allowlist` attaches the UDP6 and DNS programs. Ranges and protocol suffixes
    compile to different shapes, so the ports mix single ports, a range and both protocols.
    """
    return {
        "version": 1,
        "containers": {
            "podvm-smoke": {
                "mode": "egress-allowlist",
                "service_ports": ["8000/tcp", "9000-9002/tcp", "5353/udp"],
                "dns_allow": ["example.com"],
                "port_allow": ["443/tcp", "53/udp"],
            },
        },
    }


def root_partition_offset(image: Path) -> int:
    """Byte offset of the first MBR partition, which holds the rootfs."""
    with image.open("rb") as handle:
        sector = handle.read(512)
    if len(sector) != 512 or sector[510:] != b"\x55\xaa":
        raise PodVMError(f"{image.name} has no MBR partition table")
    entry = sector[446:462]
    start = int.from_bytes(entry[8:12], "little")
    if entry[4] in (0x00, 0xEE) or start == 0:
        raise PodVMError(f"{image.name} has no MBR root partition")
    return start * 512


GUEST_DEFAULT_POLICIES: dict[tuple[Path, str], str] = {}


def guest_default_policy(staging: Path, smoke_image: str) -> str:
    """The agent policy the staged guest applies when Init-Data carries none.

    Read from the image (default-policy.rego links to allow-all.rego): the guest's copy is not
    Kata's at the pinned revision, so a copy kept here would drift.
    """
    key = (staging, smoke_image)
    if key not in GUEST_DEFAULT_POLICIES:
        offset = root_partition_offset(staging / "podvm.raw")
        text = capture(["docker", "run", "--rm", "--entrypoint", "debugfs", "-v", f"{staging}:/podvm:ro",
                        smoke_image, "-R", "cat /etc/kata-opa/allow-all.rego", f"/podvm/podvm.raw?offset={offset}"])
        rules = re.findall(r"^default (\w+) := (\w+)$", text, re.MULTILINE)
        if (not re.search(r"^package agent_policy$", text, re.MULTILINE) or not rules
                or any(value != "true" for _, value in rules) or "policy_data" in text):
            raise PodVMError("the guest's default agent policy is not an allow-all policy")
        GUEST_DEFAULT_POLICIES[key] = text + "\n"
    return GUEST_DEFAULT_POLICIES[key]


def genpolicy_shaped(policy: str, network_policy: dict[str, Any]) -> str:
    """Add the `policy_data` the agent requires beside a network policy to a hand-written Rego.

    The agent matches entries by container name, which only genpolicy's `policy_data` pins.
    """
    if "\npolicy_data :=" in policy:
        return policy
    containers = [{"OCI": {"Annotations": {"io.kubernetes.cri.container-name": name}}}
                  for name in sorted(network_policy.get("containers", {}))]
    return policy + "\npolicy_data := " + json.dumps({"containers": containers}) + "\n"


def encode_model_initdata(models: list[dict[str, Any]], policy: str | None = None,
                          network_policy: dict[str, Any] | None = None, genpolicy: bool = True) -> str:
    content = 'algorithm = "sha384"\nversion = "0.1.0"\n[data]\n'
    # A TOML basic string containing JSON; JSON escaping also produces valid
    # TOML escapes for these validated ASCII fixture values.
    content += '"model-mounts.json" = ' + json.dumps(json.dumps(models)) + "\n"
    if network_policy is not None and genpolicy:
        if policy is None:
            raise PodVMError("a smoke network policy needs an agent policy beside it")
        policy = genpolicy_shaped(policy, network_policy)
    if policy is not None:
        content += '"policy.rego" = ' + json.dumps(policy) + "\n"
    if network_policy is not None:
        content += '"network-policy.json" = ' + json.dumps(json.dumps(network_policy)) + "\n"
    return base64.b64encode(gzip.compress(content.encode(), mtime=0)).decode()


def build_model_smoke_fixtures(temporary: Path, config: dict[str, Any]) -> list[dict[str, Any]]:
    image = model_builder(config)
    run(["docker", "run", "--rm", "--privileged",
         "-e", "MODEL_MOUNT_INTEGRATION=1",
         "-e", f"FIXTURE_UID={os.getuid()}", "-e", f"FIXTURE_GID={os.getgid()}",
         "-e", "MODEL_MOUNT_FIXTURE_DIR=/work/model-fixtures", "-w", "/model-mount",
         "-v", f"{temporary}:/work", "-v", f"{ROOT / 'assets'}:/assets:ro",
         "-v", f"{ROOT / 'assets/model-mount'}:/model-mount:ro", image, "bash", "-euc",
         'trap \'chown -R "$FIXTURE_UID:$FIXTURE_GID" /work/model-fixtures '
         '/work/fixture/rootfs/model-smoke 2>/dev/null || true\' EXIT; '
         "go test -mod=readonly -run 'TestExportSmokeFixtures|TestVerifiedMountIntegration|TestCleanupWhileModelInUse' .; "
         "CGO_ENABLED=0 go build -trimpath -buildvcs=false -o /work/fixture/rootfs/model-smoke /assets/model-smoke.go"])
    return json.loads((temporary / "model-fixtures/models.json").read_text())


SMOKE_POLICY_HEADER = "package agent_policy\nimport future.keywords.if\nimport future.keywords.in\nimport future.keywords.every\n"
SMOKE_POLICY_ENDPOINTS = (
    "CreateSandboxRequest", "DestroySandboxRequest", "CopyFileRequest", "GuestDetailsRequest",
    "GetMetricsRequest", "GetOOMEventRequest", "OnlineCPUMemRequest",
    "SetGuestDateTimeRequest", "UpdateInterfaceRequest", "UpdateRoutesRequest",
    "ListInterfacesRequest", "ListRoutesRequest", "ReadStreamRequest",
    "WriteStreamRequest", "CloseStdinRequest", "StartContainerRequest",
    "WaitProcessRequest", "SignalProcessRequest", "RemoveContainerRequest")


def model_smoke_policy(allowed: bool) -> str:
    # Authorize the original OCI binds and corresponding raw storage, before
    # the measured agent substitutes verified per-container directories.
    policy = SMOKE_POLICY_HEADER
    for endpoint in SMOKE_POLICY_ENDPOINTS:
        policy += f"default {endpoint} := true\n"
    policy += "default CreateContainerRequest := false\n"
    if allowed:
        policy += '''CreateContainerRequest := true if {
    count([m | m := input.OCI.Mounts[_]; startswith(m.destination, "/models/")]) == 2
    every m in input.OCI.Mounts {
        allowed_mount(m)
    }
}
allowed_mount(m) if { m.destination == "/proc"; m.type_ == "proc" }
allowed_mount(m) if { m.destination == "/dev"; m.type_ == "tmpfs" }
allowed_mount(m) if { m.destination == "/etc/resolv.conf"; m.type_ == "bind"; "ro" in m.options }
allowed_mount(m) if {
    m.destination in {"/models/example0", "/models/example1"}
    m.type_ == "bind"
    m.options == ["rbind", "rprivate", "ro"]
    some storage in input.storages
    storage.mount_point == m.source
    storage.fstype == "bind"
    storage.options == m.options
    storage.driver_options == []
    storage.fs_group == null
    block_transport(storage)
}
block_transport(s) if { s.driver == "scsi"; regex.match("^[0-9]+:[0-9]+$", s.source) }
block_transport(s) if { s.driver == "blk"; regex.match("^[0-9a-f]{2}(/[0-9a-f]{2})?$", s.source) }
'''
    return policy


def stop_smoke_container(temporary: Path, docker_name: str, smoke_image: str) -> None:
    subprocess.run(["docker", "stop", "--time", "10", docker_name], capture_output=True, check=False)
    subprocess.run(["docker", "rm", "-f", docker_name], capture_output=True, check=False)
    # A forced termination cannot run traps. Check the persisted backing
    # identity before detaching any still-attached harness-owned devices.
    result = subprocess.run(["docker", "run", "--rm", "--privileged", "--entrypoint", "python3",
                            "-v", f"{temporary}:/work", smoke_image,
                            "/usr/local/bin/smoke-blocks.py", "cleanup"], capture_output=True, text=True)
    if result.returncode:
        raise PodVMError(f"smoke block cleanup failed: {result.stderr}")


def smoke_model_mounts(temporary: Path, tools: Path, staging: Path, config: dict[str, Any],
                       profile: dict[str, Any], base_spec: dict[str, Any], smoke_image: str,
                       docker_name: str, diagnostics: Path, timeout: int) -> None:
    fixtures = build_model_smoke_fixtures(temporary, config)
    trusted = [{key: value for key, value in entry.items() if key != "input_path"} for entry in fixtures]
    for scenario in ("models-valid", "models-empty", "models-writable-input", "models-wrong-hash",
                     "models-wrong-identity", "models-policy-denied"):
        spec = json.loads(json.dumps(base_spec))
        spec["annotations"] = kata_annotations(staging, profile, "snp", "/podvm")
        spec["annotations"].pop("io.katacontainers.config.hypervisor.firmware")
        spec["annotations"]["io.kubernetes.cri.container-name"] = "podvm-smoke"
        spec["process"]["args"] = ["/model-smoke"]
        models = json.loads(json.dumps(trusted))
        if scenario == "models-empty":
            models = []
        else:
            spec["process"]["args"] += [m["mount_path"] for m in models]
            for fixture in fixtures:
                spec["mounts"].append({"destination": fixture["mount_path"], "source": fixture["input_path"],
                                       "type": "bind", "options": ["rbind", "rprivate", "ro"]})
        if scenario == "models-writable-input":
            spec["mounts"][-1]["options"] = ["rbind", "rprivate", "rw"]
        if scenario == "models-wrong-hash":
            models[0]["info"] = "0" * 64 + "_" + models[0]["info"].split("_", 1)[1]
        if scenario == "models-wrong-identity":
            models[0]["modelid"] = "org/model0@wrong-revision"
        policy = model_smoke_policy(scenario != "models-policy-denied") if scenario in (
            "models-valid", "models-policy-denied") else guest_default_policy(staging, smoke_image)
        spec["annotations"]["io.katacontainers.config.hypervisor.cc_init_data"] = encode_model_initdata(models, policy, smoke_network_policy())
        for name in ("runtime.log", "syslog.log"):
            (temporary / name).unlink(missing_ok=True)
            (temporary / name).write_text("")
        dump_json(temporary / "fixture/config.json", spec)
        command = ["docker", "run", "--rm", "--name", docker_name, "--privileged", "--shm-size", profile["memory"],
                   "-v", f"{tools / 'opt/kata'}:/opt/kata:ro", "-v", f"{staging}:/podvm:ro", "-v", f"{temporary}:/work",
                   smoke_image, "ctr", "--address", "/run/podvm-containerd/containerd.sock", "--namespace", "podvm-smoke",
                   "run", "--rm", "--runtime", "io.containerd.kata.v2", "--runtime-config-path", "/work/configuration.toml",
                   "--config", "/work/fixture/config.json", "podvm-model-smoke"]
        result = None
        stdout, stderr = "", ""
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
            stdout, stderr = result.stdout, result.stderr
        except subprocess.TimeoutExpired as exc:
            stdout, stderr = exc.stdout or "", exc.stderr or ""
            if isinstance(stdout, bytes):
                stdout = stdout.decode(errors="replace")
            if isinstance(stderr, bytes):
                stderr = stderr.decode(errors="replace")
        finally:
            stop_smoke_container(temporary, docker_name, smoke_image)
        output, detail = save_smoke_diagnostics(temporary, diagnostics / scenario, stdout, stderr, result is None)
        success = scenario in ("models-valid", "models-empty")
        if success and (result is None or result.returncode or stdout.strip() != "MODEL_MOUNTS_OK"):
            raise PodVMError(f"model smoke {scenario} failed:\n{detail}")
        if not success and (result is None or result.returncode == 0 or "MODEL_MOUNTS_OK" in stdout):
            raise PodVMError(f"model smoke {scenario} did not reject creation promptly:\n{detail}")
        if not success:
            reason = "blocked by policy" if scenario == "models-policy-denied" else (
                "require a read-only private block bind mount" if scenario == "models-writable-input" else "model mount helper mount failed")
            if reason not in output:
                raise PodVMError(f"model smoke {scenario} failed without model/policy rejection evidence:\n{detail}")
        log(f"model smoke passed: {scenario}")

    # Exercise init completion, isolated concurrent consumers, failed creation,
    # subsets, restart, and teardown within a real CRI-style sandbox.
    sandbox = json.loads(json.dumps(base_spec))
    sandbox["annotations"] = kata_annotations(staging, profile, "snp", "/podvm")
    sandbox["annotations"].pop("io.katacontainers.config.hypervisor.firmware")
    sandbox["annotations"]["io.kubernetes.cri.container-name"] = "podvm-smoke"
    sandbox["annotations"].update({
        "io.kubernetes.cri.container-type": "sandbox",
        "io.katacontainers.config.hypervisor.cc_init_data": encode_model_initdata(
            trusted, guest_default_policy(staging, smoke_image), smoke_network_policy()),
    })
    sandbox["process"]["args"] = ["/pause"]
    dump_json(temporary / "fixture/sandbox.json", sandbox)
    app = json.loads(json.dumps(base_spec))
    app["annotations"] = {"io.kubernetes.cri.container-type": "container",
                          "io.kubernetes.cri.sandbox-id": "podvm-model-sandbox",
                          "io.kubernetes.cri.container-name": "podvm-smoke"}
    app["process"]["args"] = ["/pause"]
    for fixture in fixtures:
        app["mounts"].append({"destination": fixture["mount_path"], "source": fixture["input_path"],
                              "type": "bind", "options": ["rbind", "rprivate", "ro"]})
    init = json.loads(json.dumps(app))
    init["process"]["args"] = ["/model-smoke"]
    init["mounts"] = [m for m in init["mounts"] if not m["destination"].startswith("/models/")]
    dump_json(temporary / "fixture/model-init.json", init)
    bad = json.loads(json.dumps(app))
    # A distinct device with the wrong identity exercises partial rollback
    # after the first model has mounted, rather than ambiguous provenance.
    original = temporary / fixtures[0]["input_path"].removeprefix("/work/")
    shutil.copyfile(original, temporary / "model-fixtures/bad.mpk")
    bad["mounts"][-1]["source"] = "/work/model-fixtures/bad.mpk"
    dump_json(temporary / "fixture/model-bad.json", bad)
    dump_json(temporary / "fixture/model-app.json", app)
    app["mounts"].pop()
    dump_json(temporary / "fixture/model-subset.json", app)
    for name in ("runtime.log", "syslog.log"):
        (temporary / name).unlink(missing_ok=True)
        (temporary / name).write_text("")
    command = ["docker", "run", "--rm", "--name", docker_name, "--privileged", "--shm-size", profile["memory"],
               "-v", f"{tools / 'opt/kata'}:/opt/kata:ro", "-v", f"{staging}:/podvm:ro", "-v", f"{temporary}:/work",
               "-v", f"{ROOT / 'assets/model-lifecycle-smoke.sh'}:/model-lifecycle-smoke.sh:ro",
               smoke_image, "sh", "/model-lifecycle-smoke.sh"]
    result = None
    stdout, stderr = "", ""
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
        stdout, stderr = result.stdout, result.stderr
    except subprocess.TimeoutExpired as exc:
        stdout, stderr = exc.stdout or "", exc.stderr or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode(errors="replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode(errors="replace")
    finally:
        stop_smoke_container(temporary, docker_name, smoke_image)
    _, detail = save_smoke_diagnostics(temporary, diagnostics / "models-lifecycle", stdout, stderr, result is None)
    guest = (diagnostics / "models-lifecycle/guest-console.log").read_text()
    if (result is None or result.returncode or stdout.count("MODEL_MOUNTS_OK") != 8
            or "MODEL_LIFECYCLE_OK" not in stdout or guest.count("model mounts ready") != 4
            or guest.count("model mounts cleaned") != 5):
        raise PodVMError(f"model smoke lifecycle failed:\n{detail}")
    log("model smoke passed: init completion, failed creation, concurrent subsets, restart, teardown")


def build_metadata_smoke_fixture(temporary: Path, staging: Path, config: dict[str, Any],
                                 default_policy: str) -> bytes:
    rootfs = temporary / "fixture/rootfs"
    (rootfs / "etc").mkdir(exist_ok=True)
    container_identity = b'ID=podvm-smoke-container\nVERSION_ID="fixture"\n'
    (rootfs / "etc/os-release").write_bytes(container_identity)
    (rootfs / "expected-container-os-release").write_bytes(container_identity)
    # Comments, CRLF, spacing, and an unrelated data key detect reserialization
    # or partial exposure of the original Init-Data document.
    initdata = (b'# Metadata byte-preservation fixture\r\nalgorithm = "sha384"\r\n'
                b'version = "0.1.0"\r\n\r\n[data]\r\nopaque = "unchanged  bytes"\r\n'
                b'"network-policy.json" = '
                + json.dumps(json.dumps(smoke_network_policy())).encode() + b'\r\n'
                + b'"policy.rego" = '
                + json.dumps(genpolicy_shaped(default_policy, smoke_network_policy())).encode() + b'\r\n')
    (rootfs / "expected-initdata.toml").write_bytes(initdata)
    dump_json(rootfs / "expected-identity.json", load_json(staging / "inputs.json")["guest_identity"])
    run(["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}",
         "-e", "CGO_ENABLED=0", "-e", "GOCACHE=/tmp/go-cache",
         "-v", f"{temporary}:/work", "-v", f"{ROOT / 'assets'}:/assets:ro",
         model_builder(config), "go", "build", "-trimpath", "-buildvcs=false",
         "-o", "/work/fixture/rootfs/metadata-smoke", "/assets/metadata-smoke.go"])
    return initdata


def smoke_metadata(temporary: Path, tools: Path, staging: Path, config: dict[str, Any],
                   profile: dict[str, Any], base_spec: dict[str, Any], smoke_image: str,
                   docker_name: str, diagnostics: Path, timeout: int) -> None:
    initdata = build_metadata_smoke_fixture(temporary, staging, config, guest_default_policy(staging, smoke_image))
    for scenario, selected, supplied in (
        ("metadata-selected", True, True),
        ("metadata-unselected", False, True),
        ("metadata-unselected-no-initdata", False, False),
        ("metadata-missing-initdata", True, False),
    ):
        spec = json.loads(json.dumps(base_spec))
        spec["annotations"] = kata_annotations(staging, profile, "snp", "/podvm")
        spec["annotations"].pop("io.katacontainers.config.hypervisor.firmware")
        spec["annotations"]["io.kubernetes.cri.container-name"] = "podvm-smoke"
        spec["process"]["args"] = ["/metadata-smoke", "selected" if selected else "unselected"]
        if selected:
            spec["process"]["env"].append("VISIBLE_CDI_DEVICES=podvm.local/metadata=all")
        if supplied:
            spec["annotations"]["io.katacontainers.config.hypervisor.cc_init_data"] = base64.b64encode(
                gzip.compress(initdata, mtime=0)).decode()
        dump_json(temporary / "fixture/config.json", spec)
        for name in ("runtime.log", "syslog.log"):
            (temporary / name).unlink(missing_ok=True)
            (temporary / name).write_text("")
        command = ["docker", "run", "--rm", "--name", docker_name, "--privileged", "--shm-size", profile["memory"],
                   "-v", f"{tools / 'opt/kata'}:/opt/kata:ro", "-v", f"{staging}:/podvm:ro", "-v", f"{temporary}:/work",
                   smoke_image, "ctr", "--address", "/run/podvm-containerd/containerd.sock", "--namespace", "podvm-smoke",
                   "run", "--rm", "--runtime", "io.containerd.kata.v2", "--runtime-config-path", "/work/configuration.toml",
                   "--config", "/work/fixture/config.json", "podvm-metadata-smoke"]
        result = None
        stdout, stderr = "", ""
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
            stdout, stderr = result.stdout, result.stderr
        except subprocess.TimeoutExpired as exc:
            stdout, stderr = exc.stdout or "", exc.stderr or ""
            if isinstance(stdout, bytes):
                stdout = stdout.decode(errors="replace")
            if isinstance(stderr, bytes):
                stderr = stderr.decode(errors="replace")
        finally:
            stop_smoke_container(temporary, docker_name, smoke_image)
        output, detail = save_smoke_diagnostics(temporary, diagnostics / scenario, stdout, stderr, result is None)
        if selected and not supplied:
            if result is None or result.returncode == 0 or "METADATA_APPLICATION_STARTED" in stdout:
                raise PodVMError(
                    f"metadata smoke {scenario} did not reject creation before execution:\n{detail}")
            # rustjail may report ENOENT from mount_from without the source path.
            # Earlier scenarios establish that the rootfs and other mounts work.
            source_path = "/run/confidential-containers/initdata/initdata.toml"
            source_failure = (source_path in output and re.search(r"mount|rootfs", output, re.I)
                              and re.search(r"No such file or directory|ENOENT", output, re.I))
            stack_failure = re.search(
                r"(?:No such file or directory|ENOENT)[^\n]*\n(?:\n)?Stack backtrace:\n"
                r"(?:[^\n]*\n){0,3}\s*\d+: rustjail::mount::mount_from\n"
                r"\s*\d+: rustjail::mount::init_rootfs\b", stderr, re.I)
            if not (source_failure or stack_failure):
                raise PodVMError(
                    f"metadata smoke {scenario} lacks rootfs mount failure evidence:\n{detail}")
        elif (result is None or result.returncode
              or stdout.strip() != "METADATA_APPLICATION_STARTED\nMETADATA_CDI_OK"):
            raise PodVMError(f"metadata smoke {scenario} failed:\n{detail}")
        log(f"metadata smoke passed: {scenario}")


LOG_SMOKE_LINES = 16384


def log_smoke_policy(logs_allowed: bool) -> str:
    policy = SMOKE_POLICY_HEADER
    for endpoint in SMOKE_POLICY_ENDPOINTS:
        allowed = logs_allowed or endpoint != "ReadStreamRequest"
        policy += f"default {endpoint} := {'true' if allowed else 'false'}\n"
    return policy + "default CreateContainerRequest := true\n"


def build_log_smoke_fixture(temporary: Path, config: dict[str, Any]) -> None:
    run(["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}",
         "-e", "CGO_ENABLED=0", "-e", "GOCACHE=/tmp/go-cache",
         "-v", f"{temporary}:/work", "-v", f"{ROOT / 'assets'}:/assets:ro",
         model_builder(config), "go", "build", "-trimpath", "-buildvcs=false",
         "-o", "/work/fixture/rootfs/log-smoke", "/assets/log-smoke.go"])


def smoke_logs(temporary: Path, tools: Path, staging: Path, config: dict[str, Any],
               profile: dict[str, Any], base_spec: dict[str, Any], smoke_image: str,
               docker_name: str, diagnostics: Path, timeout: int) -> None:
    build_log_smoke_fixture(temporary, config)
    # The allowed run proves the workload writes far more than a pipe buffer.
    # The denied run must still exit by itself without leaking any output.
    for scenario, logs_allowed in (("logs-allowed", True), ("logs-denied", False)):
        spec = json.loads(json.dumps(base_spec))
        spec["annotations"] = kata_annotations(staging, profile, "snp", "/podvm")
        spec["annotations"].pop("io.katacontainers.config.hypervisor.firmware")
        spec["annotations"]["io.kubernetes.cri.container-name"] = "podvm-smoke"
        spec["annotations"]["io.katacontainers.config.hypervisor.cc_init_data"] = encode_model_initdata(
            [], log_smoke_policy(logs_allowed), smoke_network_policy())
        spec["process"]["args"] = ["/log-smoke"]
        dump_json(temporary / "fixture/config.json", spec)
        for name in ("runtime.log", "syslog.log"):
            (temporary / name).unlink(missing_ok=True)
            (temporary / name).write_text("")
        command = ["docker", "run", "--rm", "--name", docker_name, "--privileged", "--shm-size", profile["memory"],
                   "-v", f"{tools / 'opt/kata'}:/opt/kata:ro", "-v", f"{staging}:/podvm:ro", "-v", f"{temporary}:/work",
                   smoke_image, "ctr", "--address", "/run/podvm-containerd/containerd.sock", "--namespace", "podvm-smoke",
                   "run", "--rm", "--runtime", "io.containerd.kata.v2", "--runtime-config-path", "/work/configuration.toml",
                   "--config", "/work/fixture/config.json", "podvm-log-smoke"]
        result = None
        stdout, stderr = "", ""
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
            stdout, stderr = result.stdout, result.stderr
        except subprocess.TimeoutExpired as exc:
            stdout, stderr = exc.stdout or "", exc.stderr or ""
            if isinstance(stdout, bytes):
                stdout = stdout.decode(errors="replace")
            if isinstance(stderr, bytes):
                stderr = stderr.decode(errors="replace")
        finally:
            stop_smoke_container(temporary, docker_name, smoke_image)
        _, detail = save_smoke_diagnostics(temporary, diagnostics / scenario, stdout, stderr, result is None)
        if result is None:
            raise PodVMError(f"log smoke {scenario} stalled; the workload blocked on undrained output:\n{detail}")
        if result.returncode:
            raise PodVMError(f"log smoke {scenario} failed:\n{detail}")
        if logs_allowed and (stdout.count("LOG_SMOKE_STDOUT") != LOG_SMOKE_LINES
                             or stderr.count("LOG_SMOKE_STDERR") != LOG_SMOKE_LINES
                             or "LOG_SMOKE_DONE" not in stdout):
            raise PodVMError(f"log smoke {scenario} did not deliver the complete workload output:\n{detail}")
        if not logs_allowed and "LOG_SMOKE" in stdout + stderr:
            raise PodVMError(f"log smoke {scenario} leaked workload output despite policy:\n{detail}")
        log(f"log smoke passed: {scenario}")


def smoke_network_policy_refusal(temporary: Path, tools: Path, staging: Path, config: dict[str, Any],
                                 profile: dict[str, Any], base_spec: dict[str, Any], smoke_image: str,
                                 docker_name: str, diagnostics: Path, timeout: int) -> None:
    """Check that a refused network policy fails the sandbox promptly and says why."""
    build_log_smoke_fixture(temporary, config)
    listed = '\npolicy_data := {"containers": [{"OCI": {"Annotations": {"io.kubernetes.cri.container-name": "podvm-smoke"}}}]}\n'
    scenarios = (
        ("netpol-malformed", log_smoke_policy(True),
         {"version": 1, "containers": {"podvm-smoke": {"mode": "loopback-only", "tcp_allow": [{"port": 443}]}}},
         "unknown field `tcp_allow`"),
        ("netpol-stray-entry", log_smoke_policy(True) + listed,
         {"version": 1, "containers": {"podvm-smoke": {"mode": "loopback-only"}, "not-here": {"mode": "loopback-only"}}},
         "not-here"),
        ("netpol-no-genpolicy", log_smoke_policy(True),
         {"version": 1, "containers": {"podvm-smoke": {"mode": "loopback-only"}}},
         "needs a genpolicy agent policy"),
    )
    for scenario, rego, network_policy, reason in scenarios:
        spec = json.loads(json.dumps(base_spec))
        spec["annotations"] = kata_annotations(staging, profile, "snp", "/podvm")
        spec["annotations"].pop("io.katacontainers.config.hypervisor.firmware")
        spec["annotations"]["io.kubernetes.cri.container-name"] = "podvm-smoke"
        # Use each Rego as written: adding policy_data would hide what the scenario tests.
        spec["annotations"]["io.katacontainers.config.hypervisor.cc_init_data"] = encode_model_initdata(
            [], rego, network_policy, genpolicy=False)
        spec["process"]["args"] = ["/log-smoke"]
        dump_json(temporary / "fixture/config.json", spec)
        for name in ("runtime.log", "syslog.log"):
            (temporary / name).unlink(missing_ok=True)
            (temporary / name).write_text("")
        command = ["docker", "run", "--rm", "--name", docker_name, "--privileged", "--shm-size", profile["memory"],
                   "-v", f"{tools / 'opt/kata'}:/opt/kata:ro", "-v", f"{staging}:/podvm:ro", "-v", f"{temporary}:/work",
                   smoke_image, "ctr", "--address", "/run/podvm-containerd/containerd.sock", "--namespace", "podvm-smoke",
                   "run", "--rm", "--runtime", "io.containerd.kata.v2", "--runtime-config-path", "/work/configuration.toml",
                   "--config", "/work/fixture/config.json", "podvm-netpol-smoke"]
        result = None
        stdout, stderr = "", ""
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
            stdout, stderr = result.stdout, result.stderr
        except subprocess.TimeoutExpired as exc:
            stdout, stderr = exc.stdout or "", exc.stderr or ""
            if isinstance(stdout, bytes):
                stdout = stdout.decode(errors="replace")
            if isinstance(stderr, bytes):
                stderr = stderr.decode(errors="replace")
        finally:
            stop_smoke_container(temporary, docker_name, smoke_image)
        output, detail = save_smoke_diagnostics(temporary, diagnostics / scenario, stdout, stderr, result is None)
        if result is None:
            raise PodVMError(f"network policy smoke {scenario} stalled instead of refusing the sandbox:\n{detail}")
        if result.returncode == 0 or "LOG_SMOKE" in stdout:
            raise PodVMError(f"network policy smoke {scenario} ran the workload under a refused policy:\n{detail}")
        if "network-policy.json refused" not in output or reason not in output:
            raise PodVMError(f"network policy smoke {scenario} did not report why it was refused:\n{detail}")
        log(f"network policy smoke passed: {scenario}")


def smoke(args: argparse.Namespace, config: dict[str, Any], profiles: dict[str, Any]) -> None:
    if variant_of(args) == "nvidia":
        raise PodVMError("NVIDIA smoke requires a GPU host and stock Kata NVIDIA RuntimeClass; use the generated Kubernetes examples")
    profiles = select_profiles(profiles, "cpu")
    staging = args.staging_dir.resolve()
    validate_staging(staging)
    validate_build_inputs(staging, config)
    require_tool("docker")
    require_tool("oras")
    if not all(os.access(path, os.R_OK | os.W_OK) for path in ("/dev/kvm", "/dev/vhost-vsock")):
        raise PodVMError("Kata smoke requires accessible /dev/kvm and /dev/vhost-vsock")
    # Keep fixtures in the shared workspace so ARC's Docker sidecar can mount them.
    temporary = Path(tempfile.mkdtemp(prefix=".smoke-", dir=staging.parent))
    docker_name = "podvm-smoke-" + temporary.name.removeprefix(".smoke-")
    diagnostics = staging.parent / "smoke-logs" / docker_name
    try:
        smoke_image = "podvm-smoke:" + config["sources"]["kata_containers"]["revision"][:12]
        run(["docker", "build", "--build-arg", f"BUILDER={config['build_inputs']['ubuntu_container']}",
             "-f", str(ROOT / "assets/smoke.Dockerfile"), "-t", smoke_image, str(ROOT / "assets")])
        tools = temporary / "tools"
        for name in ("runtime", "qemu"):
            pull_oci(config["oci"][name], temporary / name)
            extract_archive(only_archive(temporary / name), tools)
        for binary in ("bin/containerd-shim-kata-v2", "bin/qemu-system-x86_64"):
            if not (tools / "opt/kata" / binary).is_file():
                raise PodVMError(f"pinned runtime payload missing {binary}")
        fixture = temporary / "fixture"
        rootfs = fixture / "rootfs"
        rootfs.mkdir(parents=True)
        # Docker's loopback DNS stub cannot be reached from the guest. The
        # isolated smoke uses a public resolver; NTS authenticates time replies.
        (fixture / "resolv.conf").write_text("nameserver 1.1.1.1\n")
        pause_name = docker_name + "-pause"
        run(["docker", "create", "--name", pause_name, oci_digest_ref(config["oci"]["pause"])])
        try:
            run(["docker", "export", "--output", str(temporary / "pause.tar"), pause_name])
            extract_archive(temporary / "pause.tar", rootfs)
        finally:
            run(["docker", "rm", "-f", pause_name])
        (rootfs / "etc").mkdir(exist_ok=True)
        (rootfs / "etc/resolv.conf").write_text("")
        profile = profiles["profiles"][sorted(profiles["profiles"])[0]]
        annotations = kata_annotations(staging, profile, "snp", "/podvm")
        annotations.pop("io.katacontainers.config.hypervisor.firmware")
        annotations["io.kubernetes.cri.container-name"] = "podvm-smoke"
        annotations["io.katacontainers.config.hypervisor.cc_init_data"] = encode_model_initdata(
            [], guest_default_policy(staging, smoke_image), smoke_network_policy())
        # containerd creates its own bundle, so the exported rootfs must use
        # an absolute path inside the smoke container.
        # Kata's OCI conversion dereferences Linux.Resources unconditionally,
        # even when the container has no resource limits.
        spec = {"ociVersion": "1.0.2", "root": {"path": "/run/podvm-smoke-rootfs", "readonly": True},
            "process": {"terminal": False, "user": {"uid": 0, "gid": 0},
                "args": ["/pause", "-v"], "env": ["PATH=/bin"], "cwd": "/"},
            "hostname": "podvm-smoke", "mounts": [
                {"destination": "/proc", "type": "proc", "source": "proc"},
                {"destination": "/dev", "type": "tmpfs", "source": "tmpfs",
                 "options": ["nosuid", "noexec", "mode=755", "size=65536k"]},
                {"destination": "/etc/resolv.conf", "type": "bind", "source": "/work/fixture/resolv.conf",
                 "options": ["bind", "ro"]}],
            "linux": {"resources": {},
                "namespaces": [{"type": "pid"}, {"type": "ipc"}, {"type": "uts"}, {"type": "mount"},
                               {"type": "network", "path": "/run/netns/podvm-smoke"}]},
            "annotations": annotations}
        (temporary / "configuration.toml").write_text(smoke_config())
        pause_banner = rf"pause\.c v{re.escape(config['oci']['pause']['tag'])}(?:-\S*)?"
        for bad_hash in (False, True):
            # syslogd can recreate its log as root. Replace the previous run's
            # files using our writable directory instead of truncating them.
            for name in ("runtime.log", "syslog.log"):
                path = temporary / name
                path.unlink(missing_ok=True)
                path.write_text("")
            if bad_hash:
                params = annotations["io.katacontainers.config.hypervisor.kernel_verity_params"]
                root_hash = verity_fields(params)["root_hash"]
                replacement = ("0" if root_hash[0] != "0" else "1") + root_hash[1:]
                annotations["io.katacontainers.config.hypervisor.kernel_verity_params"] = params.replace(root_hash, replacement)
            dump_json(fixture / "config.json", spec)
            # Keep enough shared memory available for the configured guest.
            command = ["docker", "run", "--rm", "--name", docker_name, "--privileged",
                "--shm-size", profile["memory"],
                "-v", f"{tools / 'opt/kata'}:/opt/kata:ro", "-v", f"{staging}:/podvm:ro",
                "-v", f"{temporary}:/work", smoke_image,
                "ctr", "--address", "/run/podvm-containerd/containerd.sock", "--namespace", "podvm-smoke",
                "run", "--rm", "--runtime", "io.containerd.kata.v2",
                "--runtime-config-path", "/work/configuration.toml", "--config", "/work/fixture/config.json", "podvm-smoke"]
            result = None
            stdout, stderr = "", ""
            try:
                result = subprocess.run(command, capture_output=True, text=True, timeout=args.timeout)
                stdout, stderr = result.stdout, result.stderr
            except subprocess.TimeoutExpired as exc:
                # TimeoutExpired may contain bytes even when text=True.
                stdout = exc.stdout or ""
                stderr = exc.stderr or ""
                if isinstance(stdout, bytes):
                    stdout = stdout.decode(errors="replace")
                if isinstance(stderr, bytes):
                    stderr = stderr.decode(errors="replace")
            finally:
                stop_smoke_container(temporary, docker_name, smoke_image)
            output, detail = save_smoke_diagnostics(
                temporary, diagnostics / ("bad-hash" if bad_hash else "valid-hash"),
                stdout, stderr, result is None)
            # Require pause's actual version banner on stdout. Runtime logs
            # alone do not prove that the container executed successfully.
            if not bad_hash and (result is None or result.returncode
                                 or not re.fullmatch(pause_banner, stdout.strip())):
                raise PodVMError("Kata failed to execute the pause container through its agent:\n" + detail)
            if bad_hash and result is not None and result.returncode == 0:
                raise PodVMError("Kata unexpectedly executed a container with an invalid verity root hash:\n" + detail)
            if bad_hash and not re.search(r"corrupt|verification failed|unable to mount root|kernel panic", output, re.I):
                raise PodVMError("negative smoke failed without evidence of verity/root-mount rejection:\n" + detail)
        log("Kata agent executed the pinned container; invalid verity hash rejected")
        smoke_metadata(temporary, tools, staging, config, profile, spec, smoke_image,
                       docker_name, diagnostics, args.timeout)
        smoke_logs(temporary, tools, staging, config, profile, spec, smoke_image,
                   docker_name, diagnostics, args.timeout)
        smoke_network_policy_refusal(temporary, tools, staging, config, profile, spec, smoke_image,
                                     docker_name, diagnostics, args.timeout)
        for driver in ("virtio-scsi", "virtio-blk"):
            (temporary / "configuration.toml").write_text(
                smoke_config().replace('block_device_driver = "virtio-scsi"', f'block_device_driver = "{driver}"'))
            smoke_model_mounts(temporary, tools, staging, config, profile, spec, smoke_image,
                               docker_name, diagnostics / driver, args.timeout)
        log(f"smoke diagnostics written to {diagnostics}")
    finally:
        # The Docker container owns all VM processes and their runtime state.
        stop_smoke_container(temporary, docker_name, smoke_image)
        if (temporary / "fixture").exists():
            # Restore builder-created fixture ownership for temporary cleanup.
            subprocess.run(["docker", "run", "--rm", "--entrypoint", "chown",
                            "-v", f"{temporary}:/work", smoke_image, "-hR",
                            f"{os.getuid()}:{os.getgid()}", "/work/fixture"],
                           capture_output=True, check=False)
        shutil.rmtree(temporary, ignore_errors=True)


def render_launch_script(profiles: dict[str, Any]) -> str:
    profiles = select_profiles(profiles, "cpu")
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        "",
        "usage() {",
        '    echo "usage: $0 tdx <profile-id> | sev-snp <profile-id> <cpu-model>" >&2',
        "    exit 2",
        "}",
        "",
        "[[ $# -ge 2 && $# -le 3 ]] || usage",
        '[[ ( "$1" == tdx && $# -eq 2 ) || ( "$1" == sev-snp && $# -eq 3 ) ]] || usage',
        'selection="$1/$2"',
        'if [[ $# -eq 3 ]]; then selection+="/$3"; fi',
        'base_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)',
        'cmdline=$(<"${base_dir}/cmdline")',
        "profile_args=()",
        "",
        'case "${selection}" in',
    ]

    def append_argument(flag: str, value: str) -> None:
        quoted = shlex.quote(value)
        if quoted == value:
            quoted = f"'{value}'"
        lines.append(f"        {flag} {quoted}")

    for profile_id in sorted(profiles["profiles"]):
        profile = resolved_profile(profiles, profile_id, "tdx")
        qemu = profiles["tdx"]["qemu"]
        lines.extend([f"    tdx/{profile_id})", "      profile_args=("])
        for value in qemu["runtime_objects"]:
            append_argument("-object", value)
        append_argument("-machine", qemu["runtime_machine"])
        append_argument("-cpu", qemu["cpu"])
        append_argument("-smp", str(profile["cpus"]))
        append_argument("-m", profile["memory"])
        lines.append('        -bios "${base_dir}/firmware/OVMF.inteltdx.fd"')
        for value in qemu["netdevs"]:
            append_argument("-netdev", value)
        for value in qemu["runtime_devices"]:
            append_argument("-device", value)
        lines.extend(["      )", "      ;;"])

    for profile_id in sorted(profiles["profiles"]):
        for model in sorted(snp_settings(profiles, profile_id)["vcpu_types"]):
            profile = resolved_profile(profiles, profile_id, "sev", model)
            qemu = profiles["sev"]["qemu"]
            lines.extend([f"    sev-snp/{profile_id}/{model})", "      profile_args=("])
            for value in snp_runtime_objects(profiles, profile_id):
                append_argument("-object", value)
            append_argument("-machine", qemu["machine"])
            append_argument("-cpu", profile["vcpu_type"])
            append_argument("-smp", str(profile["cpus"]))
            append_argument("-m", profile["memory"])
            lines.append('        -bios "${base_dir}/firmware/AMDSEV.fd"')
            for value in qemu["netdevs"]:
                append_argument("-netdev", value)
            for value in qemu["runtime_devices"]:
                append_argument("-device", value)
            lines.extend(["      )", "      ;;"])

    lines.extend(
        [
            "    *) usage ;;",
            "esac",
            "",
            "exec qemu-system-x86_64 \\",
            "    -enable-kvm -display none -serial none -monitor none -no-reboot -nodefaults \\",
            '    -chardev stdio,id=charconsole0,signal=off \\',
            '    -kernel "${base_dir}/vmlinuz" \\',
            '    -append "${cmdline}" \\',
            '    -drive "file=${base_dir}/podvm.raw,if=none,id=root,format=raw,readonly=on" \\',
            '    "${profile_args[@]}"',
            "",
        ]
    )
    return "\n".join(lines)


def member_manifest(bundle_root: Path, config: dict[str, Any], variant: str = "cpu") -> dict[str, Any]:
    files = {}
    for path in sorted(bundle_root.rglob("*")):
        if path.is_file() and path.name != "MANIFEST.json":
            relative = path.relative_to(bundle_root).as_posix()
            files[relative] = {"sha256": sha256(path), "size": path.stat().st_size}
    return {**locked_inputs(config, variant), "files": files}


def make_tar_zst(source: Path, output: Path) -> None:
    require_tool("tar")
    require_tool("zstd")
    output.parent.mkdir(parents=True, exist_ok=True)
    tar_cmd = [
        "tar",
        "--sort=name",
        "--mtime=@0",
        "--owner=0",
        "--group=0",
        "--numeric-owner",
        "-C",
        str(source.parent),
        "-cf",
        "-",
        source.name,
    ]
    zstd_cmd = ["zstd", "-19", "-T0", "-q", "-o", str(output)]
    log("+ " + " ".join(tar_cmd) + " | " + " ".join(zstd_cmd))
    with subprocess.Popen(tar_cmd, stdout=subprocess.PIPE) as tar_process:
        assert tar_process.stdout is not None
        zstd_process = subprocess.run(zstd_cmd, stdin=tar_process.stdout, check=False)
        tar_process.stdout.close()
        tar_status = tar_process.wait()
    if tar_status or zstd_process.returncode:
        raise PodVMError("deterministic tar.zst creation failed")


def git_revision(value: str | None) -> str:
    revision = value or os.environ.get("GITHUB_SHA", "")
    if not revision:
        try:
            revision = capture(["git", "rev-parse", "HEAD"], cwd=ROOT)
        except PodVMError:
            revision = ""
    if not HEX40.fullmatch(revision):
        raise PodVMError("release source revision must be a full 40-character commit SHA")
    return revision


def validate_resolved_configuration(
    tee: str, profile_id: str, configuration: Any
) -> dict[str, Any]:
    common = {"cpus", "memory", "mode", "firmware", "kernel", "initrd", "cmdline", "disk", "qemu"}
    if tee == "tdx":
        expected = common | {
            "smbios_processor_id",
            "acpi_distribution",
            "qemu_source_version",
            "measurement_note",
        }
    else:
        expected = common | {"vcpu_type", "vmm_type", "guest_features"}
    configuration = require_exact_keys(
        configuration, expected, f"measurements.profiles.{profile_id}.{tee}.configuration"
    )
    validate_profile_dimensions(profile_id, configuration, f"measurements.profiles.{tee}")
    if configuration["mode"] != "direct":
        raise PodVMError(f"measurements.json profile {tee}/{profile_id} is not direct boot")
    if configuration["initrd"] is not None:
        raise PodVMError("raw PodVM boot must not use an initrd")
    for name in ("firmware", "kernel", "cmdline", "disk"):
        if not isinstance(configuration[name], str) or not configuration[name]:
            raise PodVMError(f"measurements.json profile {tee}/{profile_id} has invalid {name}")
    qemu_expected = {"machine", "cpu", "objects", "netdevs", "devices"}
    if tee == "tdx":
        qemu_expected.add("accel")
    qemu = require_exact_keys(
        configuration["qemu"], qemu_expected, f"measurements.profiles.{profile_id}.{tee}.qemu"
    )
    for name in ("machine", "cpu", "accel") if tee == "tdx" else ("machine", "cpu"):
        if not isinstance(qemu[name], str) or not qemu[name]:
            raise PodVMError(f"measurements.json profile {tee}/{profile_id} has invalid qemu.{name}")
    for name in ("objects", "netdevs", "devices"):
        require_string_list(qemu[name], f"measurements.profiles.{profile_id}.{tee}.qemu.{name}")
    if tee == "tdx":
        if configuration["cpus"] > 255:
            raise PodVMError(f"measurements.json profile {profile_id} exceeds the TDX vCPU limit")
        for name in ("acpi_distribution", "qemu_source_version", "measurement_note"):
            if not isinstance(configuration[name], str) or not configuration[name]:
                raise PodVMError(f"measurements.json profile {profile_id} has invalid {name}")
    else:
        if not isinstance(configuration["vcpu_type"], str) or configuration["vcpu_type"] not in SNP_VCPU_TYPES:
            raise PodVMError(f"measurements.json profile {profile_id} has unsupported vcpu_type")
        if configuration["vmm_type"] != "QEMU":
            raise PodVMError(f"measurements.json profile {profile_id} has unsupported vmm_type")
        features = configuration["guest_features"]
        if not isinstance(features, str) or not GUEST_FEATURES.fullmatch(features):
            raise PodVMError(f"measurements.json profile {profile_id} has invalid guest_features")
        if qemu["cpu"] != configuration["vcpu_type"]:
            raise PodVMError(f"measurements.json profile {profile_id} CPU model is inconsistent")
    return configuration


def validate_measurements(document: dict[str, Any]) -> None:
    require_exact_keys(document, {"schema", "release", "artifacts", "inputs", "profiles"}, "measurements.json")
    release = require_exact_keys(document["release"],
        {"version", "source_repository", "source_revision"}, "release")
    if any(not isinstance(value, str) for value in release.values()):
        raise PodVMError("release identity must contain strings")
    guest_identity(release["version"], release["source_revision"])
    repository = release["source_repository"]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise PodVMError("release source_repository must be owner/repository")
    if document["schema"] != (f"https://raw.githubusercontent.com/{repository}/"
                               f"{release['source_revision']}/schemas/measurements.schema.json"):
        raise PodVMError("measurements.json schema must use an immutable GitHub source URL")
    catalog = document.get("profiles")
    if not isinstance(catalog, dict) or not catalog:
        raise PodVMError("measurements.json must contain at least one profile")
    for profile_id, profile in catalog.items():
        if not isinstance(profile_id, str) or not PROFILE_ID.fullmatch(profile_id):
            raise PodVMError(f"measurements.json contains an invalid profile ID: {profile_id!r}")
        if not isinstance(profile, dict):
            raise PodVMError(f"measurements.profiles.{profile_id} must be a mapping")
        variant = profile_variant(profile)
        if variant == "nvidia":
            if not {"gpu", "sev"} <= set(profile) or set(profile) - {"gpu", "sev", "tdx"}:
                raise PodVMError(
                    f"measurements.profiles.{profile_id} must contain ['gpu', 'sev'] and optional 'tdx'"
                )
        else:
            require_exact_keys(profile, {"tdx", "sev"}, f"measurements.profiles.{profile_id}")
        if not isinstance(profile["sev"], dict) or not profile["sev"]:
            raise PodVMError(f"measurements.json profile {profile_id} must contain SNP models")
        if "tdx" in profile and (not isinstance(profile["tdx"], dict) or not profile["tdx"]
                                 or any(not isinstance(name, str) or not PROFILE_ID.fullmatch(name)
                                        for name in profile["tdx"])):
            raise PodVMError(f"measurements.json profile {profile_id} must key TDX records by processor")
        entries = [(tee, model, entry) for tee in ("tdx", "sev") if tee in profile
                   for model, entry in profile[tee].items()]
        shared_dimensions = None
        for tee, model, entry in entries:
            label = f"measurements.profiles.{profile_id}.{tee}.{model}"
            require_exact_keys(entry, {"configuration", "measurement"}, label)
            configuration = validate_resolved_configuration(tee, profile_id, entry["configuration"])
            dimensions = (configuration["cpus"], configuration["memory"])
            if shared_dimensions is None:
                shared_dimensions = dimensions
            elif dimensions != shared_dimensions:
                raise PodVMError(f"measurements.json profile {profile_id} has inconsistent CPU/memory")
            if tee == "sev" and model != configuration["vcpu_type"]:
                raise PodVMError(f"{label} CPU model key is inconsistent")
            if tee == "tdx":
                if not isinstance(configuration["smbios_processor_id"], str) \
                        or not SMBIOS_PROCESSOR_ID.fullmatch(configuration["smbios_processor_id"]):
                    raise PodVMError(f"{label} has an invalid smbios_processor_id")
                registers = require_exact_keys(
                    entry["measurement"], {"mr_td", "rtmr_0", "rtmr_1", "rtmr_2"}, label
                )
                values = registers.values()
            else:
                values = [entry["measurement"]]
            if any(not isinstance(value, str) or not HEX384.fullmatch(value) for value in values):
                raise PodVMError(f"{label} has invalid measurement values")
        if variant == "nvidia":
            assert shared_dimensions is not None
            validate_gpu_profile(profile_id, {"gpu": profile["gpu"],
                "cpus": shared_dimensions[0], "memory": shared_dimensions[1]})

    variants = profile_variants(document)
    require_exact_keys(document["artifacts"], variants, "measurements.artifacts")
    require_exact_keys(document["inputs"], variants, "measurements.inputs")
    safe_version = re.sub(r"[^A-Za-z0-9._-]", "_", release["version"])
    for variant in sorted(variants):
        artifact = require_exact_keys(document["artifacts"][variant],
            {"name", "sha256", "media_type"}, f"artifacts.{variant}")
        prefix = "podvm-nvidia-ubuntu" if variant == "nvidia" else "podvm-ubuntu"
        if artifact["name"] != f"{prefix}-24.04-x86_64-{safe_version}.tar.zst":
            raise PodVMError("measurements.json artifact name differs from release identity/variant")
        if not isinstance(artifact["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", artifact["sha256"]):
            raise PodVMError("measurements.json artifact SHA-256 is invalid")
        if artifact["media_type"] != "application/zstd":
            raise PodVMError("measurements.json artifact media type is invalid")
        inputs = require_exact_keys(document["inputs"][variant],
            {"platform", "build_inputs", "sources", "oci", "local_assets", "measurement_tools",
             "measurement_fingerprint", "launch_profiles_sha256"}, f"inputs.{variant}")
        for name in ("measurement_fingerprint", "launch_profiles_sha256"):
            if not isinstance(inputs[name], str) or not re.fullmatch(r"[0-9a-f]{64}", inputs[name]):
                raise PodVMError(f"inputs.{variant}.{name} must be a SHA-256 digest")
        for name in ("platform", "build_inputs", "sources", "oci", "local_assets", "measurement_tools"):
            if not isinstance(inputs[name], dict):
                raise PodVMError(f"inputs.{variant}.{name} must be a mapping")


def validate_profile_coverage(
    catalog: Any, profiles: dict[str, Any], label: str
) -> None:
    if not isinstance(catalog, dict) or set(catalog) != set(profiles["profiles"]):
        raise PodVMError(f"{label} do not exactly match configured profiles")
    for profile_id, entry in catalog.items():
        spec = profiles["profiles"][profile_id]
        nvidia = profile_variant(spec) == "nvidia"
        expected_keys = {"sev"}
        if nvidia:
            expected_keys.add("gpu")
        if has_tdx_measurement(spec):
            expected_keys.add("tdx")
        require_exact_keys(entry, expected_keys, f"{label}.{profile_id}")
        if nvidia and entry["gpu"] != spec["gpu"]:
            raise PodVMError(f"{label}.{profile_id}.gpu differs from configured GPU layout")
        expected_models = set(snp_settings(profiles, profile_id)["vcpu_types"])
        if not isinstance(entry["sev"], dict) or set(entry["sev"]) != expected_models:
            raise PodVMError(f"{label}.{profile_id}.sev do not exactly match endorsed models")
        if "tdx" in entry and (not isinstance(entry["tdx"], dict)
                               or set(entry["tdx"]) != set(tdx_processors(profiles, profile_id))):
            raise PodVMError(f"{label}.{profile_id}.tdx do not exactly match declared processors")


def validate_raw_measurements(
    raw: dict[str, Any], config: dict[str, Any], profiles: dict[str, Any], variant: str = "cpu"
) -> None:
    profiles = select_profiles(profiles, variant)
    nvidia = variant == "nvidia"
    require_exact_keys(raw, {"profiles", "tools", "fingerprint", "variant"}, "raw measurements")
    if raw["variant"] != variant:
        raise PodVMError("raw measurements have the wrong variant")
    expected_tools = {
        "tdx_measure": tdx_tool_provenance(config),
        "sev_snp_measure": config["sources"]["sev_snp_measure"],
    }
    if raw["tools"] != expected_tools:
        raise PodVMError("raw measurement tool provenance does not match versions.yaml")
    raw_catalog = raw["profiles"]
    if not isinstance(raw_catalog, dict):
        raise PodVMError("raw measurements profiles must be a mapping")
    if nvidia:
        for name, entry in raw_catalog.items():
            if not isinstance(entry, dict):
                raise PodVMError(f"raw measurements.{name} must be a mapping")
            if "gpu" in entry:
                raise PodVMError(f"raw measurements.{name} must not embed gpu metadata")
        raw_catalog = {name: {"gpu": profiles["profiles"].get(name, {}).get("gpu"), **entry}
                       for name, entry in raw["profiles"].items()}
    validate_profile_coverage(raw_catalog, profiles, "raw measurements")
    if not isinstance(raw["fingerprint"], str) or not re.fullmatch(r"[0-9a-f]{64}", raw["fingerprint"]):
        raise PodVMError("raw measurement input fingerprint is invalid")
    for profile_id, entry in raw["profiles"].items():
        for processor, registers in entry.get("tdx", {}).items():
            registers = require_exact_keys(
                registers, {"mr_td", "rtmr_0", "rtmr_1", "rtmr_2"}, f"raw.{profile_id}.tdx.{processor}"
            )
            for name, value in registers.items():
                measurement_value(value, f"{profile_id}.{processor}.{name}")
        for model, value in entry["sev"].items():
            measurement_value(value, f"{profile_id}.{model}.snp_launch_measurement")


def package(
    args: argparse.Namespace, config: dict[str, Any], profiles: dict[str, Any]
) -> None:
    variant = variant_of(args)
    profiles = select_profiles(profiles, variant)
    staging = args.staging_dir.resolve()
    validate_staging(staging, variant)
    raw = load_json(args.raw_measurements)
    identity = validate_build_inputs(staging, config, variant)
    validate_raw_measurements(raw, config, profiles, variant)
    if raw["fingerprint"] != measurement_fingerprint(staging, config, profiles, variant):
        raise PodVMError("stale measurements: staged assets or launch inputs changed; remeasure")
    revision = git_revision(args.source_revision)
    if identity != guest_identity(args.release_version, revision):
        raise PodVMError("release version/source revision does not match the guest image; rebuild and remeasure")
    dist = args.dist_dir.resolve()
    safe_clean(dist, args.workspace)
    safe_version = re.sub(r"[^A-Za-z0-9._-]", "_", args.release_version)
    if not safe_version:
        raise PodVMError("release version is empty")
    bundle_name = f"podvm-{'nvidia-' if variant == 'nvidia' else ''}ubuntu-24.04-x86_64-{safe_version}.tar.zst"
    bundle_root = dist / "bundle" / "podvm"
    shutil.copytree(staging, bundle_root)
    write_kata_examples(bundle_root, profiles, variant)
    smoke_log = bundle_root / "smoke-serial.log"
    if smoke_log.exists():
        smoke_log.unlink()
    launcher = bundle_root / "launch-podvm.sh"
    launcher.write_text(render_launch_script(profiles) if variant == "cpu" else
                        "#!/bin/sh\necho 'NVIDIA GPU launches require the stock Kata NVIDIA RuntimeClass and GPU device plugin; see kata/README.md' >&2\nexit 2\n")
    launcher.chmod(0o755)
    dump_json(bundle_root / "launch-profiles.json", profiles)
    shutil.copytree(ROOT / "LICENSES", bundle_root / "LICENSES")
    (bundle_root / "schemas").mkdir()
    shutil.copy2(
        ROOT / "schemas" / "measurements.schema.json",
        bundle_root / "schemas" / "measurements.schema.json",
    )
    shutil.copy2(
        ROOT / "schemas" / "launch-profiles.schema.json",
        bundle_root / "schemas" / "launch-profiles.schema.json",
    )
    shutil.copy2(ROOT / "schemas/model-mounts.schema.json", bundle_root / "schemas/model-mounts.schema.json")
    dump_json(bundle_root / "MANIFEST.json", member_manifest(bundle_root, config, variant))
    bundle = dist / bundle_name
    make_tar_zst(bundle_root, bundle)

    repository = args.source_repository or os.environ.get("GITHUB_REPOSITORY", "local/podvm")
    catalog = {}
    for profile_id in sorted(profiles["profiles"]):
        spec = profiles["profiles"][profile_id]
        entry: dict[str, Any] = {}
        if variant == "nvidia":
            entry["gpu"] = spec["gpu"]
        if has_tdx_measurement(spec):
            entry["tdx"] = {
                processor: {
                    "configuration": resolved_configuration(staging, profiles, "tdx", profile_id, processor),
                    "measurement": raw["profiles"][profile_id]["tdx"][processor],
                }
                for processor in tdx_processors(profiles, profile_id)
            }
        entry["sev"] = {
            model: {
                "configuration": resolved_configuration(staging, profiles, "sev", profile_id, model),
                "measurement": raw["profiles"][profile_id]["sev"][model],
            }
            for model in sorted(snp_settings(profiles, profile_id)["vcpu_types"])
        }
        catalog[profile_id] = entry
    measurements = {
        "schema": (
            f"https://raw.githubusercontent.com/{repository}/{revision}/"
            "schemas/measurements.schema.json"
        ),
        "release": {
            "version": args.release_version,
            "source_repository": repository,
            "source_revision": revision,
        },
        "artifacts": {variant: {"name": bundle_name, "sha256": sha256(bundle), "media_type": "application/zstd"}},
        "inputs": {variant: catalog_inputs(config, profiles, variant, raw["fingerprint"])},
        "profiles": catalog,
    }
    validate_measurements(measurements)
    dump_json(dist / "catalog-part.json", measurements)
    shutil.rmtree(dist / "bundle")
    validate_package(dist, config, profiles)
    log(f"variant package written to {dist}; run assemble to create release assets")


def catalog_inputs(config: dict[str, Any], profiles: dict[str, Any], variant: str,
                   fingerprint: str) -> dict[str, Any]:
    return {
        **locked_inputs(config, variant),
        "local_assets": local_asset_hashes(variant),
        "measurement_tools": {
            "tdx_measure": tdx_tool_provenance(config),
            "sev_snp_measure": config["sources"]["sev_snp_measure"],
        },
        "measurement_fingerprint": fingerprint,
        "launch_profiles_sha256": profile_fingerprint(profiles, variant),
    }


def validate_catalog(document: dict[str, Any], profiles: dict[str, Any] | None = None,
                     config: dict[str, Any] | None = None) -> None:
    validate_measurements(document)
    if profiles is None:
        return
    validate_profile_coverage(document["profiles"], profiles, "release measurements")
    for variant, inputs in document["inputs"].items():
        if inputs["launch_profiles_sha256"] != profile_fingerprint(profiles, variant):
            raise PodVMError(f"stale {variant} launch configuration; remeasure and package")
        if config is not None and inputs != catalog_inputs(
                config, profiles, variant, inputs["measurement_fingerprint"]):
            raise PodVMError(f"stale {variant} package provenance; rebuild, remeasure and package")
    for profile_id, entry in document["profiles"].items():
        records = [(tee, model, record) for tee in ("tdx", "sev") if tee in entry
                   for model, record in entry[tee].items()]
        for tee, model, record in records:
            expected = resolved_profile(profiles, profile_id, tee, model)
            if any(record["configuration"][key] != value for key, value in expected.items()):
                raise PodVMError(f"release profile {profile_id}/{tee}/{model} differs from configuration")


def validate_catalog_files(directory: Path, document: dict[str, Any], catalog_name: str,
                           *, checksums: bool) -> None:
    names = {artifact["name"] for artifact in document["artifacts"].values()}
    expected = names | {catalog_name} | ({"SHA256SUMS"} if checksums else set())
    actual = {entry.name for entry in directory.iterdir()}
    if actual != expected or any(not (directory / name).is_file() for name in expected):
        raise PodVMError(f"invalid package/release assets: expected {sorted(expected)}, found {sorted(actual)}")
    hashes = {}
    for artifact in document["artifacts"].values():
        hashes[artifact["name"]] = sha256(directory / artifact["name"])
        if hashes[artifact["name"]] != artifact["sha256"]:
            raise PodVMError(f"bundle checksum differs from catalog: {artifact['name']}")
    if checksums:
        hashes[catalog_name] = sha256(directory / catalog_name)
        expected_lines = {f"{digest}  {name}" for name, digest in hashes.items()}
        actual_lines = (directory / "SHA256SUMS").read_text().splitlines()
        if set(actual_lines) != expected_lines or len(actual_lines) != len(expected_lines):
            raise PodVMError("SHA256SUMS content is invalid")


def validate_package(directory: Path, config: dict[str, Any],
                     profiles: dict[str, Any]) -> dict[str, Any]:
    document = load_json(directory / "catalog-part.json")
    validate_measurements(document)
    if len(document["artifacts"]) != 1:
        raise PodVMError("a variant package must contain exactly one artifact")
    variant = next(iter(document["artifacts"]))
    validate_catalog(document, select_profiles(profiles, variant), config)
    validate_catalog_files(directory, document, "catalog-part.json", checksums=False)
    return document


def validate_release(dist: Path, profiles: dict[str, Any] | None = None,
                     config: dict[str, Any] | None = None) -> None:
    document = load_json(dist / "measurements.json")
    validate_catalog(document, profiles, config)
    validate_catalog_files(dist, document, "measurements.json", checksums=True)


def assemble(args: argparse.Namespace, config: dict[str, Any], profiles: dict[str, Any]) -> None:
    variants = profile_variants(profiles)
    directories = [directory.resolve() for directory in (args.package_dir or [
        ROOT / "build" / "packages" / variant for variant in sorted(variants)
    ])]
    dist, workspace = args.dist_dir.resolve(), args.workspace.resolve()
    if dist == workspace or workspace not in dist.parents:
        raise PodVMError(f"refusing to replace unsafe release path: {dist}")
    if any(dist == directory or dist in directory.parents or directory in dist.parents
           for directory in directories):
        raise PodVMError("release output must not overlap an input package directory")
    if dist.exists() and not dist.is_dir():
        raise PodVMError(f"release output is not a directory: {dist}")

    combined: dict[str, Any] = {"artifacts": {}, "inputs": {}, "profiles": {}}
    bundles = {}
    for directory in directories:
        part = validate_package(directory, config, profiles)
        for name in ("schema", "release"):
            if name in combined and combined[name] != part[name]:
                raise PodVMError(f"package {name} identities do not match")
            combined[name] = part[name]
        for name in ("artifacts", "inputs", "profiles"):
            duplicates = set(combined[name]) & set(part[name])
            if duplicates:
                raise PodVMError(f"duplicate {name} in packages: {sorted(duplicates)}")
            combined[name].update(part[name])
        for artifact in part["artifacts"].values():
            bundles[artifact["name"]] = directory / artifact["name"]
    validate_catalog(combined, profiles, config)

    # Assemble and validate separately so any input/copy failure leaves the previous
    # release intact. Keep a backup until the final rename succeeds.
    dist.parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=".podvm-assemble-", dir=dist.parent))
    backup = work / "previous"
    committed = False
    try:
        output = work / "release"
        output.mkdir()
        for name, source in sorted(bundles.items()):
            shutil.copy2(source, output / name)
        dump_json(output / "measurements.json", combined)
        hashes = {artifact["name"]: artifact["sha256"] for artifact in combined["artifacts"].values()}
        hashes["measurements.json"] = sha256(output / "measurements.json")
        (output / "SHA256SUMS").write_text("\n".join(
            f"{hashes[name]}  {name}" for name in sorted(hashes)) + "\n")
        validate_release(output, profiles, config)
        if dist.exists():
            dist.rename(backup)
        try:
            output.rename(dist)
        except OSError:
            if backup.exists():
                try:
                    backup.rename(dist)
                except OSError as exc:
                    raise PodVMError(f"could not restore release; previous output retained at {backup}: {exc}") from exc
            raise
        committed = True
    finally:
        if committed or not backup.exists():
            shutil.rmtree(work)
    log(f"release assets written to {dist}")


def command_verify(
    args: argparse.Namespace, config: dict[str, Any], profiles: dict[str, Any]
) -> None:
    validate_lock(config)
    validate_profiles(profiles)
    if not args.offline:
        verify_oci(config, provenance=not args.skip_provenance, variant=variant_of(args))
    log("dependency lock verified")


def command_validate(
    args: argparse.Namespace, config: dict[str, Any], profiles: dict[str, Any]
) -> None:
    validate_lock(config)
    validate_profiles(profiles)
    if args.staging_dir and getattr(args, "validate_staging", True):
        validate_staging(args.staging_dir.resolve(), variant_of(args))
    if args.dist_dir and getattr(args, "validate_dist", True):
        validate_release(args.dist_dir.resolve(), profiles, config)
    log("validation passed")


def command_all(
    args: argparse.Namespace, config: dict[str, Any], profiles: dict[str, Any]
) -> None:
    build(args, config, profiles)
    if variant_of(args) == "cpu":
        smoke(args, config, profiles)
    else:
        log("NVIDIA GPU boot and CUDA validation require a GPU host; no hardware claim is made")
    install_tools(args, config, profiles)
    measure(args, config, profiles)
    package(args, config, profiles)


def parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    common.add_argument("--profiles", type=Path)
    common.add_argument("--workspace", type=Path, default=ROOT)
    variant_common = argparse.ArgumentParser(add_help=False, parents=[common])
    variant_common.add_argument("--variant", choices=("cpu", "nvidia"), default="cpu")
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="command", required=True)

    verify = sub.add_parser("verify", parents=[variant_common])
    verify.add_argument("--offline", action="store_true")
    verify.add_argument("--skip-provenance", action="store_true")
    sub.add_parser("tools", parents=[variant_common])

    build_parser = sub.add_parser("build", parents=[variant_common])
    build_parser.add_argument("--work-dir", type=Path)
    build_parser.add_argument("--staging-dir", type=Path)
    build_parser.add_argument("--release-version", default="dev")
    build_parser.add_argument("--source-revision")

    smoke_parser = sub.add_parser("smoke", parents=[variant_common])
    smoke_parser.add_argument("--staging-dir", type=Path)
    smoke_parser.add_argument("--timeout", type=int, default=180)

    measure_parser = sub.add_parser("measure", parents=[variant_common])
    measure_parser.add_argument("--staging-dir", type=Path)
    measure_parser.add_argument("--raw-measurements", type=Path)

    package_parser = sub.add_parser("package", parents=[variant_common])
    package_parser.add_argument("--staging-dir", type=Path)
    package_parser.add_argument("--raw-measurements", type=Path)
    package_parser.add_argument("--dist-dir", type=Path)
    package_parser.add_argument("--release-version", required=True)
    package_parser.add_argument("--source-revision")
    package_parser.add_argument("--source-repository")

    validate_parser = sub.add_parser("validate", parents=[variant_common])
    validate_parser.add_argument("--staging-dir", type=Path)
    validate_parser.add_argument("--dist-dir", type=Path)

    all_parser = sub.add_parser("all", parents=[variant_common])
    all_parser.add_argument("--work-dir", type=Path)
    all_parser.add_argument("--staging-dir", type=Path)
    all_parser.add_argument("--timeout", type=int, default=180)
    all_parser.add_argument("--raw-measurements", type=Path)
    all_parser.add_argument("--dist-dir", type=Path)
    all_parser.add_argument("--release-version", required=True)
    all_parser.add_argument("--source-revision")
    all_parser.add_argument("--source-repository")
    assemble_parser = sub.add_parser("assemble", parents=[common])
    assemble_parser.add_argument("--package-dir", type=Path, action="append",
                                 help="variant package directory (repeatable; defaults to configured variants)")
    assemble_parser.add_argument("--dist-dir", type=Path)
    return cli


def main() -> int:
    args = parser().parse_args()
    try:
        configure_variant_paths(args)
        config = load_yaml(args.config)
        profiles = load_yaml(args.profiles)
        validate_lock(config)
        validate_profiles(profiles)
        commands = {
            "verify": command_verify,
            "build": build,
            "tools": install_tools,
            "smoke": smoke,
            "measure": measure,
            "package": package,
            "validate": command_validate,
            "all": command_all,
            "assemble": assemble,
        }
        commands[args.command](args, config, profiles)
        return 0
    except (PodVMError, OSError) as exc:
        print(f"podvm: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
