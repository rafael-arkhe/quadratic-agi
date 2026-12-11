// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/**
 * @title InferenceAttestation
 * @dev Gated on-chain registry for anchoring verified inference roots from
 *      OmniNode / SPICE / AFiR / Intel TDX / ZKML verifiers.
 *
 *      Security model:
 *      - Only authorized attesters granted by the governance `admin` may anchor
 *        attestations directly via `recordAttestation`, or authorize a relayer
 *        via an EIP-712 typed signature (`recordAttestationWithSignature`).
 *      - This contract records verified anchor metadata on-chain; it does NOT
 *        perform trustless on-chain ML-DSA-65, Intel DCAP, or SNARK verification.
 */
contract InferenceAttestation {
    enum ProvenanceRoute {
        AfirDefault,
        TeeAccelerated,
        ZkmlCertified
    }

    struct Attestation {
        bytes32 inferenceRoot;
        string modelWeightsCid;
        ProvenanceRoute provenanceRoute;
        bytes32 proofDigest;
        bytes32 measurementDigest;
        address attester;
        uint256 timestamp;
        bool exists;
        bool revoked;
    }

    /// @dev secp256k1 half-order bound for EIP-2 low-s signature enforcement.
    uint256 private constant SECP256K1_N_DIV_2 =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    bytes32 public constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    bytes32 public constant ATTESTATION_TYPEHASH =
        keccak256(
            "RecordAttestation(bytes32 inferenceRoot,bytes32 modelWeightsCidHash,uint8 provenanceRoute,bytes32 proofDigest,bytes32 measurementDigest,address attester,uint256 nonce,uint256 deadline)"
        );

    bytes32 public immutable DOMAIN_SEPARATOR;

    address public admin;
    uint256 public attestationCount;

    mapping(address => bool) public authorizedAttesters;
    mapping(address => uint256) public nonces;
    mapping(bytes32 => Attestation) public attestations;

    error UnauthorizedAdmin();
    error UnauthorizedAttester();
    error ZeroAddress();
    error EmptyModelWeightsCid();
    error InvalidSignature();
    error SignatureExpired();
    error AttestationNotFound();
    error AttestationAlreadyRevoked();

    event AdminTransferred(address indexed previousAdmin, address indexed newAdmin);
    event AttesterGranted(address indexed attester, address indexed grantedBy);
    event AttesterRevoked(address indexed attester, address indexed revokedBy);
    event AttestationRevoked(bytes32 indexed attestationId, address indexed revokedBy);

    event InferenceAttested(
        bytes32 indexed attestationId,
        bytes32 indexed inferenceRoot,
        string modelWeightsCid,
        ProvenanceRoute provenanceRoute,
        bytes32 proofDigest,
        bytes32 measurementDigest,
        address indexed attester,
        uint256 timestamp
    );

    modifier onlyAdmin() {
        if (msg.sender != admin) revert UnauthorizedAdmin();
        _;
    }

    modifier onlyAuthorizedAttester() {
        if (!authorizedAttesters[msg.sender]) revert UnauthorizedAttester();
        _;
    }

    constructor(address initialAdmin) {
        if (initialAdmin == address(0)) revert ZeroAddress();
        admin = initialAdmin;
        DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                keccak256(bytes("ArkheInferenceAttestation")),
                keccak256(bytes("1")),
                block.chainid,
                address(this)
            )
        );
        emit AdminTransferred(address(0), initialAdmin);
    }

    function transferAdmin(address newAdmin) external onlyAdmin {
        if (newAdmin == address(0)) revert ZeroAddress();
        address previous = admin;
        admin = newAdmin;
        emit AdminTransferred(previous, newAdmin);
    }

    function grantAttester(address attester) external onlyAdmin {
        if (attester == address(0)) revert ZeroAddress();
        authorizedAttesters[attester] = true;
        emit AttesterGranted(attester, msg.sender);
    }

    function revokeAttester(address attester) external onlyAdmin {
        if (attester == address(0)) revert ZeroAddress();
        authorizedAttesters[attester] = false;
        emit AttesterRevoked(attester, msg.sender);
    }

    function revokeAttestation(bytes32 attestationId) external onlyAdmin {
        Attestation storage record = attestations[attestationId];
        if (!record.exists) revert AttestationNotFound();
        if (record.revoked) revert AttestationAlreadyRevoked();
        record.revoked = true;
        emit AttestationRevoked(attestationId, msg.sender);
    }

    /**
     * @notice Record a verified inference attestation anchor as an authorized attester.
     * @param inferenceRoot SPICE Merkle root of the verified inference chain.
     * @param modelWeightsCid Content identifier of the model weights.
     * @param provenanceRoute Proof route (AFiR, Intel TDX, or ZKML).
     * @param proofDigest Digest (e.g. BLAKE3) of the verified receipt, TDX quote, or ZKML proof.
     * @param measurementDigest Enclave measurement digest (e.g. MRTD digest for TDX, or bytes32(0)).
     */
    function recordAttestation(
        bytes32 inferenceRoot,
        string calldata modelWeightsCid,
        ProvenanceRoute provenanceRoute,
        bytes32 proofDigest,
        bytes32 measurementDigest
    ) external onlyAuthorizedAttester returns (bytes32) {
        return
            _recordAttestation(
                inferenceRoot,
                modelWeightsCid,
                provenanceRoute,
                proofDigest,
                measurementDigest,
                msg.sender
            );
    }

    /**
     * @notice Record a verified inference attestation anchor using an EIP-712 signature
     *         from an authorized attester, allowing any relayer to submit the transaction.
     */
    function recordAttestationWithSignature(
        bytes32 inferenceRoot,
        string calldata modelWeightsCid,
        ProvenanceRoute provenanceRoute,
        bytes32 proofDigest,
        bytes32 measurementDigest,
        address attester,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external returns (bytes32) {
        if (block.timestamp > deadline) revert SignatureExpired();
        if (attester == address(0) || !authorizedAttesters[attester]) {
            revert UnauthorizedAttester();
        }
        if (v != 27 && v != 28) revert InvalidSignature();
        if (uint256(s) > SECP256K1_N_DIV_2) revert InvalidSignature();

        uint256 currentNonce = nonces[attester];
        {
            bytes32 structHash = keccak256(
                abi.encode(
                    ATTESTATION_TYPEHASH,
                    inferenceRoot,
                    keccak256(bytes(modelWeightsCid)),
                    uint8(provenanceRoute),
                    proofDigest,
                    measurementDigest,
                    attester,
                    currentNonce,
                    deadline
                )
            );
            bytes32 digest = keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, structHash));
            address recovered = ecrecover(digest, v, r, s);
            if (recovered == address(0) || recovered != attester) {
                revert InvalidSignature();
            }
        }

        nonces[attester] = currentNonce + 1;

        return
            _recordAttestation(
                inferenceRoot,
                modelWeightsCid,
                provenanceRoute,
                proofDigest,
                measurementDigest,
                attester
            );
    }

    function _recordAttestation(
        bytes32 inferenceRoot,
        string calldata modelWeightsCid,
        ProvenanceRoute provenanceRoute,
        bytes32 proofDigest,
        bytes32 measurementDigest,
        address attester
    ) internal returns (bytes32) {
        if (bytes(modelWeightsCid).length == 0) revert EmptyModelWeightsCid();

        uint256 sequence = attestationCount;
        attestationCount = sequence + 1;

        bytes32 attestationId = keccak256(
            abi.encodePacked(
                inferenceRoot,
                modelWeightsCid,
                uint8(provenanceRoute),
                proofDigest,
                measurementDigest,
                attester,
                block.timestamp,
                sequence
            )
        );

        attestations[attestationId] = Attestation({
            inferenceRoot: inferenceRoot,
            modelWeightsCid: modelWeightsCid,
            provenanceRoute: provenanceRoute,
            proofDigest: proofDigest,
            measurementDigest: measurementDigest,
            attester: attester,
            timestamp: block.timestamp,
            exists: true,
            revoked: false
        });

        emit InferenceAttested(
            attestationId,
            inferenceRoot,
            modelWeightsCid,
            provenanceRoute,
            proofDigest,
            measurementDigest,
            attester,
            block.timestamp
        );

        return attestationId;
    }

    /**
     * @notice Returns true if `attestationId` was anchored on-chain by an authorized
     *         attester and has not been revoked.
     * @dev Anchor existence and revocation check ONLY — does not perform on-chain
     *      cryptographic verification of AFiR, Intel TDX DCAP, or ZKML proofs.
     */
    function isAttestationAnchorActive(bytes32 attestationId) public view returns (bool) {
        Attestation storage record = attestations[attestationId];
        return record.exists && !record.revoked;
    }

    /**
     * @notice Backwards-compatible alias for `isAttestationAnchorActive`.
     * @dev Checks recorded anchor existence and revocation status ONLY; callers must
     *      not treat this as trustless on-chain cryptographic proof verification.
     */
    function verifyAttestation(bytes32 attestationId) external view returns (bool) {
        return isAttestationAnchorActive(attestationId);
    }
}
