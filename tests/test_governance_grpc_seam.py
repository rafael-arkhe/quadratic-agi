"""Teste de costura (failing-if-removed) do cliente mTLS gRPC em `agi_core.copilot.governance`."""

from __future__ import annotations

from concurrent import futures
import datetime
import ipaddress

import blake3
import grpc
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

from agi_core.proto.arkhe.federation.v1 import (
    federation_pb2 as pb,
    federation_pb2_grpc as pb_grpc,
)


def _issue_mtls() -> tuple[bytes, bytes, bytes, bytes, bytes]:
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "arkhe-seam-ca")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)

    def _leaf(cn: str) -> tuple[bytes, bytes]:
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.DNSName("localhost"),
                        x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                    ]
                ),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )
        return (
            cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )

    srv_cert, srv_key = _leaf("arkhe-runtime.local")
    cli_cert, cli_key = _leaf("quadratic-agi.local")
    return ca_pem, srv_cert, srv_key, cli_cert, cli_key


class _SeamWorkServicer(pb_grpc.WorkSubmissionServiceServicer):
    def SubmitWork(self, request, context):
        if request.protocol_version != "arkhe.federation.v1":
            context.abort(grpc.StatusCode.FAILED_PRECONDITION, "protocol_version mismatch")
        if not request.intent.signature or not request.telemetry_attestation.signature:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "assinatura ausente")
        return pb.SubmitWorkResponse(
            protocol_version="arkhe.federation.v1",
            receipt=pb.ExecutionReceipt(
                protocol_version="arkhe.federation.v1",
                receipt_id="rcpt-qagi-mtls-001",
                intent_digest=request.intent.canonical_digest,
                evidence_record_hash=blake3.blake3(b"qagi-evidence").digest(),
                status="COMMITTED",
            ),
            verdict=pb.FormalVerdict(
                protocol_version="arkhe.federation.v1",
                verdict_code=pb.AGI_VERDICT_CODE_OK,
            ),
            authenticated_actor="quadratic-agi.local",
        )


def test_governance_grpc_mtls_roundtrip(tmp_path) -> None:
    from agi_core.copilot.governance import GovernanceGrpcClient, GovernanceGrpcConfig

    ca_pem, srv_cert, srv_key, cli_cert, cli_key = _issue_mtls()
    ca_file = tmp_path / "ca.pem"
    cert_file = tmp_path / "client.pem"
    key_file = tmp_path / "client.key"
    ca_file.write_bytes(ca_pem)
    cert_file.write_bytes(cli_cert)
    key_file.write_bytes(cli_key)

    server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    pb_grpc.add_WorkSubmissionServiceServicer_to_server(_SeamWorkServicer(), server)
    srv_creds = grpc.ssl_server_credentials(
        [(srv_key, srv_cert)],
        root_certificates=ca_pem,
        require_client_auth=True,
    )
    port = server.add_secure_port("127.0.0.1:0", srv_creds)
    server.start()
    try:
        signing_key = ed25519.Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        cfg = GovernanceGrpcConfig(
            runtime_target=f"127.0.0.1:{port}",
            server_domain="localhost",
            ca_cert_path=str(ca_file),
            client_cert_path=str(cert_file),
            client_key_path=str(key_file),
            signing_key_bytes=signing_key,
            tenant_id="tenant-qagi",
        )
        client = GovernanceGrpcClient(cfg)
        resp = client.submit_work(
            prompt="verificar governança AGI-N1 via malha mTLS gRPC",
            capability="simulate",
            telemetry={"cpu_usage": 18.0, "network_latency": 9.0},
        )
        assert resp.receipt.receipt_id == "rcpt-qagi-mtls-001"
        assert resp.verdict.verdict_code == pb.AGI_VERDICT_CODE_OK
        assert resp.authenticated_actor == "quadratic-agi.local"
    finally:
        server.stop(grace=0)
