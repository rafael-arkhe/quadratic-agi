// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import "../InferenceAttestation.sol";

interface Vm {
    function prank(address msgSender) external;
    function expectRevert(bytes4 revertSelector) external;
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function addr(uint256 privateKey) external returns (address);
}

/**
 * @title InferenceAttestationTest
 * @dev Foundry-compatible unit tests for authorized recording, unauthorized rejection,
 *      attester revocation, attestation revocation, and EIP-712 signed anchoring.
 */
contract InferenceAttestationTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    InferenceAttestation internal registry;
    address internal admin = address(0xA11CE);
    address internal attester = address(0xB0B);
    address internal unauthorized = address(0xBAD);

    function setUp() public {
        registry = new InferenceAttestation(admin);
    }

    function testAuthorizedAttesterCanRecordAndVerifyAnchor() public {
        vm.prank(admin);
        registry.grantAttester(attester);

        bytes32 root = keccak256("spice-root-1");
        bytes32 proofDigest = keccak256("tdx-quote-bytes");
        bytes32 measurementDigest = keccak256("tdx-mrtd");

        vm.prank(attester);
        bytes32 id = registry.recordAttestation(
            root,
            "bafk2-llama3-weights",
            InferenceAttestation.ProvenanceRoute.TeeAccelerated,
            proofDigest,
            measurementDigest
        );

        require(registry.isAttestationAnchorActive(id), "anchor should be active");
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
            bool revoked
        ) = registry.attestations(id);

        require(storedRoot == root, "root mismatch");
        require(keccak256(bytes(storedCid)) == keccak256(bytes("bafk2-llama3-weights")), "cid mismatch");
        require(storedRoute == InferenceAttestation.ProvenanceRoute.TeeAccelerated, "route mismatch");
        require(storedProofDigest == proofDigest, "proofDigest mismatch");
        require(storedMeasurementDigest == measurementDigest, "measurementDigest mismatch");
        require(storedAttester == attester, "attester mismatch");
        require(exists && !revoked, "exists/revoked mismatch");
    }

    function testUnauthorizedCallerReverts() public {
        vm.prank(unauthorized);
        vm.expectRevert(InferenceAttestation.UnauthorizedAttester.selector);
        registry.recordAttestation(
            keccak256("forged-root"),
            "bafk2-weights",
            InferenceAttestation.ProvenanceRoute.AfirDefault,
            keccak256("forged-proof"),
            bytes32(0)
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
            keccak256("proof"),
            bytes32(0)
        );
    }

    function testAdminCanRevokeAttestationAnchor() public {
        vm.prank(admin);
        registry.grantAttester(attester);

        vm.prank(attester);
        bytes32 id = registry.recordAttestation(
            keccak256("root-to-revoke"),
            "bafk2-weights",
            InferenceAttestation.ProvenanceRoute.AfirDefault,
            keccak256("afir-receipt"),
            bytes32(0)
        );
        require(registry.verifyAttestation(id), "should be active before revocation");

        vm.prank(admin);
        registry.revokeAttestation(id);

        require(!registry.isAttestationAnchorActive(id), "should be inactive after revocation");
        require(!registry.verifyAttestation(id), "verifyAttestation should return false");
    }

    function testRecordAttestationWithEip712SignatureAndReplayRejection() public {
        uint256 signerPk = 0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef;
        address signer = vm.addr(signerPk);

        vm.prank(admin);
        registry.grantAttester(signer);

        uint256 deadline = block.timestamp + 3600;
        (uint8 v, bytes32 r, bytes32 s) = _signAttestation(
            SignParams({
                signerPk: signerPk,
                signer: signer,
                root: keccak256("signed-root"),
                cidHash: keccak256(bytes("bafk2-weights-signed")),
                route: InferenceAttestation.ProvenanceRoute.AfirDefault,
                proofDigest: keccak256("afir-digest"),
                measurementDigest: bytes32(0),
                nonce: registry.nonces(signer),
                deadline: deadline
            })
        );

        // Relayer (unauthorized address) submits valid signature from authorized signer
        vm.prank(unauthorized);
        bytes32 id = registry.recordAttestationWithSignature(
            keccak256("signed-root"),
            "bafk2-weights-signed",
            InferenceAttestation.ProvenanceRoute.AfirDefault,
            keccak256("afir-digest"),
            bytes32(0),
            signer,
            deadline,
            v,
            r,
            s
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
            keccak256("afir-digest"),
            bytes32(0),
            signer,
            deadline,
            v,
            r,
            s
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
