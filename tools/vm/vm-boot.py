#!/usr/bin/env python3
"""
vm-boot.py — Boot test para ArkheOS.

Instala uma imagem OCI bootc num disco virtual com composefs backend,
arranca em QEMU com KVM e UEFI, e verifica se o sistema atinge multi-user.target.

Uso:
    ./vm-boot.py --oci /tmp/arkhe-os.oci --disk /tmp/arkhe-os.qcow2

Baseado no script do NyraOS (tools/vm/vm-boot.py).
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

SHADOW_RESULT_MARKER = "ARKHE_SHADOW_RESULT:"
SHADOW_PAYLOAD_DRIVE_SERIAL = "ARKHE_SHADOW_PAYLOAD"
SHADOW_PAYLOAD_DRIVE_OPTS = f"format=raw,readonly=on,if=virtio,serial={SHADOW_PAYLOAD_DRIVE_SERIAL}"


def write_shadow_payload_seed(action_payload: dict[str, Any], seed_path: Path) -> Path:
    """Serializa `action_payload` em disco seed raw somente-leitura alinhado a 512 bytes."""
    encoded = json.dumps(
        action_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    target_size = max(4096, ((len(encoded) + 1 + 511) // 512) * 512)
    padded = encoded + (b" " * (target_size - len(encoded) - 1)) + b"\n"
    seed_path.write_bytes(padded)
    os.chmod(seed_path, 0o444)
    return seed_path


def run(cmd, **kwargs):
    """Executa comando e falha em erro."""
    result = subprocess.run(cmd, capture_output=True, text=True, **kwargs)
    if result.returncode != 0:
        print(f"FALHA: {' '.join(cmd)}", file=sys.stderr)
        print(result.stderr, file=sys.stderr)
        sys.exit(result.returncode)
    return result


def create_ephemeral_overlay(base_disk: Path, overlay_path: Path) -> Path:
    """Cria um overlay qcow2 efêmero sobre o disco base somente-leitura."""
    run(
        [
            "qemu-img",
            "create",
            "-f",
            "qcow2",
            "-F",
            "qcow2",
            "-b",
            str(base_disk.resolve()),
            str(overlay_path),
        ]
    )
    return overlay_path


def build_airgapped_qemu_cmd(
    overlay_disk: Path,
    *,
    payload_seed_disk: Path,
    ovmf: str | None = None,
    memory_mb: int = 1024,
) -> list[str]:
    """Monta comando QEMU/KVM air-gapped com `-nic none` e disco seed somente-leitura."""
    cmd = [
        "qemu-system-x86_64",
        "-enable-kvm",
        "-m",
        str(memory_mb),
        "-cpu",
        "host",
        "-drive",
        f"if=virtio,file={overlay_disk},format=qcow2",
        "-drive",
        f"file={payload_seed_disk},{SHADOW_PAYLOAD_DRIVE_OPTS}",
        "-nic",
        "none",
        "-nographic",
        "-serial",
        "mon:stdio",
        "-no-reboot",
    ]
    if ovmf:
        cmd.extend(["-bios", ovmf])
    return cmd


def _load_action_payload(raw_payload: str) -> dict[str, Any]:
    candidate = Path(raw_payload)
    if candidate.exists() and candidate.is_file():
        return json.loads(candidate.read_text(encoding="utf-8"))
    return json.loads(raw_payload)


def _canonical_snapshot_digest(snapshot: dict[str, Any]) -> str:
    payload = {
        "action": str(snapshot.get("action", "")),
        "modified_targets": sorted(str(t) for t in snapshot.get("modified_targets", [])),
        "safety_invariants_ok": bool(snapshot.get("safety_invariants_ok", False)),
        "violated_invariants": sorted(str(v) for v in snapshot.get("violated_invariants", [])),
        "metadata": dict(sorted((snapshot.get("metadata") or {}).items())),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def run_shadow_snapshot(
    base_disk: Path,
    action_payload: dict[str, Any],
    *,
    timeout: int = 60,
    result_json: Path | None = None,
    memory_mb: int = 1024,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Executa avaliação sombra em overlay qcow2 efêmero com `-nic none` e descarta o snapshot."""
    if not base_disk.exists():
        raise FileNotFoundError(
            f"FAIL_CLOSED: disco base qcow2 não encontrado para snapshot sombra: {base_disk}"
        )

    temp_dir = Path(tempfile.mkdtemp(prefix="arkhe-shadow-kvm-"))
    overlay_path = temp_dir / "ephemeral-overlay.qcow2"
    payload_seed_path = temp_dir / "action-payload.raw"
    serial_log = temp_dir / "shadow-serial.log"

    try:
        write_shadow_payload_seed(action_payload, payload_seed_path)
        ovmf_candidates = [
            "/usr/share/OVMF/OVMF_CODE.fd",
            "/usr/share/edk2/ovmf/OVMF_CODE.fd",
        ]
        ovmf = next((p for p in ovmf_candidates if os.path.exists(p)), None)
        qemu_cmd = build_airgapped_qemu_cmd(
            overlay_path,
            payload_seed_disk=payload_seed_path,
            ovmf=ovmf,
            memory_mb=memory_mb,
        )
        if "-nic" not in qemu_cmd or "none" not in qemu_cmd:
            raise RuntimeError("FAIL_CLOSED: modo KVM sombra exige '-nic none'")
        if not any(SHADOW_PAYLOAD_DRIVE_OPTS in arg for arg in qemu_cmd):
            raise RuntimeError(
                "FAIL_CLOSED: modo KVM sombra exige disco seed somente-leitura "
                f"({SHADOW_PAYLOAD_DRIVE_OPTS})"
            )

        if dry_run:
            # Modo --dry-run restrito exclusivamente a ambientes de teste (CI sem /dev/kvm).
            in_test_env = (
                os.environ.get("ARKHE_SHADOW_ALLOW_DRY_RUN") == "1"
                or "PYTEST_CURRENT_TEST" in os.environ
                or "CARGO_PKG_NAME" in os.environ
            )
            if not in_test_env:
                raise RuntimeError(
                    "FAIL_CLOSED: --dry-run é permitido apenas em ambiente de teste "
                    "(defina ARKHE_SHADOW_ALLOW_DRY_RUN=1 apenas em suítes de teste)"
                )
            if not payload_seed_path.exists():
                raise RuntimeError("FAIL_CLOSED: disco seed de payload não foi serializado")
            # Valida leitura round-trip do disco seed somente-leitura serializado.
            seed_payload = json.loads(payload_seed_path.read_bytes().decode("utf-8"))
            overlay_path.write_bytes(b"QCOW2_DRY_RUN_OVERLAY")
            fixture_effect = seed_payload.get("simulated_effect")
            if isinstance(fixture_effect, dict):
                snapshot = {
                    "action": str(fixture_effect.get("action") or seed_payload.get("action") or ""),
                    "modified_targets": sorted(
                        str(t) for t in fixture_effect.get("modified_targets", [])
                    ),
                    "safety_invariants_ok": bool(fixture_effect.get("safety_invariants_ok", False)),
                    "violated_invariants": sorted(
                        str(v) for v in fixture_effect.get("violated_invariants", [])
                    ),
                    "metadata": dict(fixture_effect.get("metadata") or {}),
                }
                snapshot["digest"] = str(fixture_effect.get("digest") or "")
            else:
                expected = seed_payload.get("expected_effect") or {}
                snapshot = {
                    "action": str(expected.get("action") or seed_payload.get("action") or ""),
                    "modified_targets": sorted(
                        str(t) for t in expected.get("modified_targets", [])
                    ),
                    "safety_invariants_ok": bool(expected.get("safety_invariants_ok", False)),
                    "violated_invariants": sorted(
                        str(v) for v in expected.get("violated_invariants", [])
                    ),
                    "metadata": dict(expected.get("metadata") or {}),
                }
                snapshot["digest"] = ""
            snapshot["network_mode"] = "airgapped (-nic none)"
            snapshot["qemu_cmd"] = qemu_cmd
        else:
            create_ephemeral_overlay(base_disk, overlay_path)
            with open(serial_log, "w", encoding="utf-8") as log:
                proc = subprocess.Popen(
                    qemu_cmd,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                )
                try:
                    rc = proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired as exc:
                    proc.kill()
                    proc.wait()
                    raise TimeoutError(
                        f"FAIL_CLOSED: timeout KVM air-gapped após {timeout}s"
                    ) from exc

            if rc != 0:
                raise RuntimeError(f"FAIL_CLOSED: QEMU/KVM air-gapped encerrou com código {rc}")

            content = serial_log.read_text(encoding="utf-8", errors="ignore")
            marker_line = next(
                (
                    line.split(SHADOW_RESULT_MARKER, 1)[1].strip()
                    for line in content.splitlines()
                    if SHADOW_RESULT_MARKER in line
                ),
                None,
            )
            if not marker_line:
                raise RuntimeError(
                    "FAIL_CLOSED: saída serial da VM sombra não contém marcador de resultado"
                )
            snapshot = json.loads(marker_line)
            if not isinstance(snapshot, dict) or not snapshot.get("action"):
                raise RuntimeError("FAIL_CLOSED: snapshot JSON retornado pela VM sombra é inválido")
            snapshot.setdefault("digest", _canonical_snapshot_digest(snapshot))
            snapshot["network_mode"] = "airgapped (-nic none)"

        if result_json is not None:
            result_json.write_text(
                json.dumps(snapshot, sort_keys=True, ensure_ascii=False),
                encoding="utf-8",
            )
        return snapshot
    finally:
        if payload_seed_path.exists():
            try:
                os.chmod(payload_seed_path, 0o600)
            except OSError:
                pass
            payload_seed_path.unlink()
        if overlay_path.exists():
            overlay_path.unlink()
        shutil.rmtree(temp_dir, ignore_errors=True)


def install_to_disk(oci: Path, disk: Path):
    """Instala a imagem OCI no disco com composefs backend."""
    if disk.exists():
        disk.unlink()

    # Cria disco qcow2 de 4 GiB
    run(["qemu-img", "create", "-f", "qcow2", str(disk), "4G"])

    # Instala via bootc (requer root)
    run(
        [
            "sudo",
            "bootc",
            "install",
            "to-disk",
            "--composefs-backend",
            "--bootloader",
            "systemd",
            "--filesystem",
            "ext4",
            "--target",
            str(disk),
            f"oci-archive:{oci}",
        ]
    )


def boot_qemu(disk: Path, log_path: Path, timeout: int = 300):
    """Arranca QEMU com KVM e UEFI, captura serial para log."""
    # Localiza OVMF
    ovmf_candidates = [
        "/usr/share/OVMF/OVMF_CODE.fd",
        "/usr/share/edk2/ovmf/OVMF_CODE.fd",
    ]
    ovmf = next((p for p in ovmf_candidates if os.path.exists(p)), None)
    if not ovmf:
        print("ERRO: OVMF não encontrado", file=sys.stderr)
        sys.exit(1)

    cmd = [
        "qemu-system-x86_64",
        "-enable-kvm",
        "-m",
        "2048",
        "-cpu",
        "host",
        "-drive",
        f"if=virtio,file={disk},format=qcow2",
        "-bios",
        ovmf,
        "-nographic",
        "-serial",
        "mon:stdio",
        "-no-reboot",
    ]

    print(f"Arrancando QEMU (timeout {timeout}s)...")
    with open(log_path, "w") as log:
        proc = subprocess.Popen(
            cmd,
            stdout=log,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
        )
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            print(f"Timeout após {timeout}s")


def check_boot(log_path: Path) -> bool:
    """Verifica se o sistema atingiu multi-user.target."""
    content = log_path.read_text(errors="ignore")
    if "Reached target Multi-User System" in content:
        print("PASS: sistema atingiu multi-user.target")
        return True

    # Fallback: procura login prompt
    if "login:" in content or "getty" in content:
        print("PASS: login prompt encontrado (multi-user implícito)")
        return True

    print("FAIL: sistema não atingiu multi-user.target", file=sys.stderr)
    print("Últimas 50 linhas do log:", file=sys.stderr)
    print("\n".join(content.splitlines()[-50:]), file=sys.stderr)
    return False


def main():
    parser = argparse.ArgumentParser(
        description="Boot test e avaliação sombra KVM air-gapped para ArkheOS"
    )
    parser.add_argument(
        "--shadow-snapshot",
        action="store_true",
        help="Executa avaliação sombra em overlay qcow2 efêmero com -nic none",
    )
    parser.add_argument(
        "--base-disk",
        type=Path,
        default=None,
        help="Disco base qcow2 somente-leitura para modo --shadow-snapshot",
    )
    parser.add_argument(
        "--action-payload",
        type=str,
        default=None,
        help="Payload JSON (inline ou caminho de arquivo) para modo --shadow-snapshot",
    )
    parser.add_argument(
        "--result-json",
        type=Path,
        default=None,
        help="Caminho de saída JSON determinístico no modo --shadow-snapshot",
    )
    parser.add_argument(
        "--memory-mb",
        type=int,
        default=1024,
        help="Memória RAM em MiB para o fork KVM sombra",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Valida comando -nic none e overlay efêmero sem inicializar /dev/kvm",
    )
    parser.add_argument("--oci", type=Path, required=False, help="Caminho para o oci-archive")
    parser.add_argument(
        "--disk", type=Path, default=Path("/tmp/arkhe-os.qcow2"), help="Caminho para o disco qcow2"
    )
    parser.add_argument(
        "--log",
        type=Path,
        default=Path("/tmp/arkhe-os-boot.log"),
        help="Caminho para o log de boot",
    )
    parser.add_argument("--timeout", type=int, default=300, help="Timeout de execução (s)")
    args = parser.parse_args()

    if args.shadow_snapshot:
        if args.base_disk is None or args.action_payload is None:
            print(
                "ERRO: --shadow-snapshot exige --base-disk e --action-payload",
                file=sys.stderr,
            )
            sys.exit(2)
        try:
            payload = _load_action_payload(args.action_payload)
            snapshot = run_shadow_snapshot(
                args.base_disk,
                payload,
                timeout=args.timeout,
                result_json=args.result_json,
                memory_mb=args.memory_mb,
                dry_run=args.dry_run,
            )
            print(json.dumps(snapshot, sort_keys=True, ensure_ascii=False))
            sys.exit(0)
        except Exception as exc:
            print(f"FAIL_CLOSED: {exc}", file=sys.stderr)
            sys.exit(1)

    if args.oci is None or not args.oci.exists():
        print(f"ERRO: {args.oci} não existe", file=sys.stderr)
        sys.exit(1)

    install_to_disk(args.oci, args.disk)
    boot_qemu(args.disk, args.log, args.timeout)

    if check_boot(args.log):
        sys.exit(0)
    else:
        sys.exit(1)


if __name__ == "__main__":
    main()
