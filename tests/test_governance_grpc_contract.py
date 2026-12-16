"""Teste de contrato parametrizado da malha mTLS gRPC para `agi_core` (`quadratic-agi`)."""

from __future__ import annotations

from concurrent import futures
import datetime
import ipaddress

import blake3
import grpc
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

from agi_core.proto.arkhe.federation.v1 import (
    federation_pb2 as pb,
    federation_pb2_grpc as pb_grpc,
)

FEDERATION_PROTOCOL_VERSION = "arkhe.federation.v1"


def _make_mtls_bundle() -> tuple[bytes, bytes, bytes, bytes, bytes]:
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "arkhe-qagi-ca")])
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

    def _issue(cn: str) -> tuple[bytes, bytes]:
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

    srv_cert, srv_key = _issue("arkhe-runtime.local")
    cli_cert, cli_key = _issue("quadratic-agi.local")
    return ca_pem, srv_cert, srv_key, cli_cert, cli_key


class _ContractEvidenceServicer(pb_grpc.EvidenceQueryServiceServicer):
    def GetObject(self, request, context):
        if request.protocol_version != FEDERATION_PROTOCOL_VERSION:
            context.abort(grpc.StatusCode.FAILED_PRECONDITION, "protocol_version mismatch")
        return pb.GetObjectResponse(
            protocol_version=FEDERATION_PROTOCOL_VERSION,
            found=True,
            kind=request.kind,
            digest=request.digest,
            payload=f"canonical:{request.kind}".encode("utf-8"),
        )


@pytest.mark.parametrize("object_kind", [1, 2, 3, 4, 5])
def test_grpc_mtls_contract_five_object_kinds(object_kind: int) -> None:
    ca_pem, srv_cert, srv_key, cli_cert, cli_key = _make_mtls_bundle()
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    pb_grpc.add_EvidenceQueryServiceServicer_to_server(_ContractEvidenceServicer(), server)
    creds = grpc.ssl_server_credentials(
        [(srv_key, srv_cert)],
        root_certificates=ca_pem,
        require_client_auth=True,
    )
    port = server.add_secure_port("127.0.0.1:0", creds)
    server.start()
    try:
        cli_creds = grpc.ssl_channel_credentials(
            root_certificates=ca_pem,
            private_key=cli_key,
            certificate_chain=cli_cert,
        )
        with grpc.secure_channel(
            f"127.0.0.1:{port}",
            cli_creds,
            options=[("grpc.ssl_target_name_override", "localhost")],
        ) as ch:
            stub = pb_grpc.EvidenceQueryServiceStub(ch)
            resp = stub.GetObject(
                pb.GetObjectRequest(
                    protocol_version=FEDERATION_PROTOCOL_VERSION,
                    tenant_id="tenant-qagi",
                    kind=object_kind,
                    digest=blake3.blake3(b"obj").digest(),
                )
            )
            assert resp.found is True
            assert resp.kind == object_kind
            assert resp.payload == f"canonical:{object_kind}".encode("utf-8")
    finally:
        server.stop(grace=0)
