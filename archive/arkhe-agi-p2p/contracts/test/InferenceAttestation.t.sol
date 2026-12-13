// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import "../InferenceAttestation.sol";

interface Vm {
    function prank(address msgSender) external;
    function warp(uint256 newTimestamp) external;
    function expectRevert(bytes4 revertSelector) external;
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function addr(uint256 privateKey) external returns (address);
}

/**
 * @dev Mock route verifier that accepts proof bytes whose keccak256 matches
 *      `proofDigest` and is non-empty.
 */
contract MockRouteVerifier is IAttestationVerifier {
    function verifyProof(
        bytes32,
        bytes32 proofDigest,
        bytes32,
        bytes calldata proof
    ) external pure returns (bool) {
        return proof.length > 0 && keccak256(proof) == proofDigest;
    }
}

/**
 * @dev Mock route verifier that always rejects proofs.
 */
contract RejectingRouteVerifier is IAttestationVerifier {
    function verifyProof(bytes32, bytes32, bytes32, bytes calldata) external pure returns (bool) {
        return false;
    }
}

/**
 * @title InferenceAttestationTest
 * @dev Foundry-compatible unit tests for authorized recording, route verifier
 *      enforcement, two-step timelocked admin transfer, attester/attestation
 *      revocation, and EIP-712 signed anchoring.
 */
contract InferenceAttestationTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    InferenceAttestation internal registry;
    MockRouteVerifier internal mockVerifier;
    RejectingRouteVerifier internal rejectingVerifier;

    address internal admin = address(0xA11CE);
    address internal newAdmin = address(0xA11CE2);
    address internal attester = address(0xB0B);
    address internal unauthorized = address(0xBAD);

    function setUp() public {
        registry = new InferenceAttestation(admin);
        mockVerifier = new MockRouteVerifier();
        rejectingVerifier = new RejectingRouteVerifier();

        vm.prank(admin);
        registry.setRouteVerifier(
            InferenceAttestation.ProvenanceRoute.AfirDefault,
            address(mockVerifier)
        );
        vm.prank(admin);
        registry.setRouteVerifier(
            InferenceAttestation.ProvenanceRoute.TeeAccelerated,
            address(mockVerifier)
        );
    }

    function testAuthorizedAttesterCanRecordAndVerifyAnchor() public {
        vm.prank(admin);
        registry.grantAttester(attester);

        bytes memory proof = bytes("tdx-quote-bytes");
        bytes32 root = keccak256("spice-root-1");
        bytes32 proofDigest = keccak256(proof);
        bytes32 measurementDigest = keccak256("tdx-mrtd");

        vm.prank(attester);
        bytes32 id = registry.recordAttestation(
            root,
            "bafk2-llama3-weights",
            InferenceAttestation.ProvenanceRoute.TeeAccelerated,
            proofDigest,
            measurementDigest,
            proof
        );

        require(registry.isAttestationAnchorActive(id), "anchor should be active");
        require(registry.isAttestationProofVerified(id), "proof should be verified");
        require(registry.verifyAttestation(id), "verifyAttestation should return true");

        (
            bytes32 storedRoot,
            string memory storedCid,
            InferenceAttestation.ProvenanceRoute storedRoute,
            bytes32 storedProofDigest,
            bytes32 storedMeasurementDigest,
            address storedAttester,
            ,
            bool exists,
            bool revoked,
            bool proofVerified
        ) = registry.attestations(id);

        require(storedRoot == root, "root mismatch");
        require(keccak256(bytes(storedCid)) == keccak256(bytes("bafk2-llama3-weights")), "cid mismatch");
        require(storedRoute == InferenceAttestation.ProvenanceRoute.TeeAccelerated, "route mismatch");
        require(storedProofDigest == proofDigest, "proofDigest mismatch");
        require(storedMeasurementDigest == measurementDigest, "measurementDigest mismatch");
        require(storedAttester == attester, "attester mismatch");
        require(exists && !revoked && proofVerified, "exists/revoked/proofVerified mismatch");
    }

    function testInvalidProofRejectedByRouteVerifier() public {
        vm.prank(admin);
        registry.grantAttester(attester);

        bytes memory forgedProof = bytes("wrong-proof-payload");
        bytes32 expectedDigest = keccak256(bytes("real-proof-payload"));

        vm.prank(attester);
        vm.expectRevert(InferenceAttestation.ProofVerificationFailed.selector);
        registry.recordAttestation(
            keccak256("spice-root-invalid"),
            "bafk2-weights",
            InferenceAttestation.ProvenanceRoute.AfirDefault,
            expectedDigest,
            bytes32(0),
            forgedProof
        );

        // Unconfigured ZkmlCertified route must revert with VerifierNotConfigured
        vm.prank(attester);
        vm.expectRevert(InferenceAttestation.VerifierNotConfigured.selector);
        registry.recordAttestation(
            keccak256("zkml-root"),
            "bafk2-weights",
            InferenceAttestation.ProvenanceRoute.ZkmlCertified,
            keccak256(bytes("zk-proof")),
            bytes32(0),
            bytes("zk-proof")
        );

        // Configure rejecting verifier for ZkmlCertified and ensure rejection
        vm.prank(admin);
        registry.setRouteVerifier(
            InferenceAttestation.ProvenanceRoute.ZkmlCertified,
            address(rejectingVerifier)
        );
        vm.prank(attester);
        vm.expectRevert(InferenceAttestation.ProofVerificationFailed.selector);
        registry.recordAttestation(
            keccak256("zkml-root"),
            "bafk2-weights",
            InferenceAttestation.ProvenanceRoute.ZkmlCertified,
            keccak256(bytes("zk-proof")),
            bytes32(0),
            bytes("zk-proof")
        );
    }

    function testTwoStepTimelockedAdminTransfer() public {
        // Non-admin cannot propose admin transfer
        vm.prank(unauthorized);
        vm.expectRevert(InferenceAttestation.UnauthorizedAdmin.selector);
        registry.proposeAdmin(newAdmin);

        // Admin proposes transfer
        vm.prank(admin);
        registry.proposeAdmin(newAdmin);
        require(registry.pendingAdmin() == newAdmin, "pendingAdmin mismatch");

        // Accepting before timelock expires must revert
        vm.prank(newAdmin);
        vm.expectRevert(InferenceAttestation.AdminTransferTimelockActive.selector);
        registry.acceptAdmin();

        // Unauthorized caller cannot accept
        vm.warp(block.timestamp + registry.ADMIN_TRANSFER_DELAY());
        vm.prank(unauthorized);
        vm.expectRevert(InferenceAttestation.UnauthorizedPendingAdmin.selector);
        registry.acceptAdmin();

        // Admin can cancel a pending transfer
        vm.prank(admin);
        registry.cancelAdminTransfer();
        require(registry.pendingAdmin() == address(0), "pendingAdmin should be cleared");

        // Re-propose and complete after timelock
        vm.prank(admin);
        registry.proposeAdmin(newAdmin);
        vm.warp(block.timestamp + registry.ADMIN_TRANSFER_DELAY());

        vm.prank(newAdmin);
        registry.acceptAdmin();
        require(registry.admin() == newAdmin, "admin transfer failed");
        require(registry.pendingAdmin() == address(0), "pendingAdmin should be zero");

        // Old admin no longer has privileges
        vm.prank(admin);
        vm.expectRevert(InferenceAttestation.UnauthorizedAdmin.selector);
        registry.grantAttester(attester);
    }

    function testUnauthorizedCallerReverts() public {
        vm.prank(unauthorized);
        vm.expectRevert(InferenceAttestation.UnauthorizedAttester.selector);
        registry.recordAttestation(
            keccak256("forged-root"),
            "bafk2-weights",
            InferenceAttestation.ProvenanceRoute.AfirDefault,
            keccak256(bytes("forged-proof")),
            bytes32(0),
            bytes("forged-proof")
        );
    }

    function testNonAdminCannotGrantAttester() public {
        vm.prank(unauthorized);
        vm.expectRevert(InferenceAttestation.UnauthorizedAdmin.selector);
        registry.grantAttester(unauthorized);
    }

    function testRevokedAttesterCannotRecord() public {
        vm.prank(admin);
        registry.grantAttester(attester);

        vm.prank(admin);
        registry.revokeAttester(attester);

        vm.prank(attester);
        vm.expectRevert(InferenceAttestation.UnauthorizedAttester.selector);
        registry.recordAttestation(
            keccak256("post-revocation-root"),
            "bafk2-weights",
            InferenceAttestation.ProvenanceRoute.AfirDefault,
            keccak256(bytes("proof")),
            bytes32(0),
            bytes("proof")
        );
    }

    function testAdminCanRevokeAttestationAnchor() public {
        vm.prank(admin);
        registry.grantAttester(attester);

        bytes memory proof = bytes("afir-receipt");
        vm.prank(attester);
        bytes32 id = registry.recordAttestation(
            keccak256("root-to-revoke"),
            "bafk2-weights",
            InferenceAttestation.ProvenanceRoute.AfirDefault,
            keccak256(proof),
            bytes32(0),
            proof
        );
        require(registry.verifyAttestation(id), "should be active before revocation");

        vm.prank(admin);
        registry.revokeAttestation(id);

        require(!registry.isAttestationAnchorActive(id), "should be inactive after revocation");
        require(!registry.isAttestationProofVerified(id), "proof check should fail after revocation");
        require(!registry.verifyAttestation(id), "verifyAttestation should return false");
    }

    function testRecordAttestationWithEip712SignatureAndReplayRejection() public {
        uint256 signerPk = 0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef;
        address signer = vm.addr(signerPk);

        vm.prank(admin);
        registry.grantAttester(signer);

        bytes memory proof = bytes("afir-digest-proof");
        bytes32 proofDigest = keccak256(proof);
        uint256 deadline = block.timestamp + 3600;
        (uint8 v, bytes32 r, bytes32 s) = _signAttestation(
            SignParams({
                signerPk: signerPk,
                signer: signer,
                root: keccak256("signed-root"),
                cidHash: keccak256(bytes("bafk2-weights-signed")),
                route: InferenceAttestation.ProvenanceRoute.AfirDefault,
                proofDigest: proofDigest,
                measurementDigest: bytes32(0),
                nonce: registry.nonces(signer),
                deadline: deadline
            })
        );

        InferenceAttestation.Eip712Signature memory sig =
            InferenceAttestation.Eip712Signature({v: v, r: r, s: s});

        // Relayer submitting invalid proof bytes must revert even with valid EIP-712 signature
        vm.prank(unauthorized);
        vm.expectRevert(InferenceAttestation.ProofVerificationFailed.selector);
        registry.recordAttestationWithSignature(
            keccak256("signed-root"),
            "bafk2-weights-signed",
            InferenceAttestation.ProvenanceRoute.AfirDefault,
            proofDigest,
            bytes32(0),
            bytes("bad-proof"),
            signer,
            deadline,
            sig
        );

        // Relayer (unauthorized address) submits valid signature + valid proof from authorized signer
        vm.prank(unauthorized);
        bytes32 id = registry.recordAttestationWithSignature(
            keccak256("signed-root"),
            "bafk2-weights-signed",
            InferenceAttestation.ProvenanceRoute.AfirDefault,
            proofDigest,
            bytes32(0),
            proof,
            signer,
            deadline,
            sig
        );
        require(registry.verifyAttestation(id), "signed attestation should be active");
        require(registry.nonces(signer) == 1, "nonce should increment");

        // Replaying the same signature must revert
        vm.prank(unauthorized);
        vm.expectRevert(InferenceAttestation.InvalidSignature.selector);
        registry.recordAttestationWithSignature(
            keccak256("signed-root"),
            "bafk2-weights-signed",
            InferenceAttestation.ProvenanceRoute.AfirDefault,
            proofDigest,
            bytes32(0),
            proof,
            signer,
            deadline,
            sig
        );
    }

    struct SignParams {
        uint256 signerPk;
        address signer;
        bytes32 root;
        bytes32 cidHash;
        InferenceAttestation.ProvenanceRoute route;
        bytes32 proofDigest;
        bytes32 measurementDigest;
        uint256 nonce;
        uint256 deadline;
    }

    function _signAttestation(SignParams memory p) internal returns (uint8 v, bytes32 r, bytes32 s) {
        bytes32 structHash = keccak256(
            abi.encode(
                registry.ATTESTATION_TYPEHASH(),
                p.root,
                p.cidHash,
                uint8(p.route),
                p.proofDigest,
                p.measurementDigest,
                p.signer,
                p.nonce,
                p.deadline
            )
        );
        bytes32 digest = keccak256(
            abi.encodePacked("\x19\x01", registry.DOMAIN_SEPARATOR(), structHash)
        );
        return vm.sign(p.signerPk, digest);
    }
}
