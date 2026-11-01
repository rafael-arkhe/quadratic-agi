// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/**
 * @title InferenceAttestation
 * @dev On-chain registry for inference root attestation anchoring OmniNode / SPICE / AFiR receipts.
 */
contract InferenceAttestation {
    struct Attestation {
        bytes32 inferenceRoot;
        string modelWeightsCid;
        address attester;
        uint256 timestamp;
        bool exists;
    }

    mapping(bytes32 => Attestation) public attestations;

    event InferenceAttested(
        bytes32 indexed attestationId,
        bytes32 indexed inferenceRoot,
        string modelWeightsCid,
        address indexed attester,
        uint256 timestamp
    );

    function recordAttestation(
        bytes32 inferenceRoot,
        string calldata modelWeightsCid
    ) external returns (bytes32) {
        bytes32 attestationId = keccak256(
            abi.encodePacked(inferenceRoot, modelWeightsCid, msg.sender, block.timestamp)
        );

        attestations[attestationId] = Attestation({
            inferenceRoot: inferenceRoot,
            modelWeightsCid: modelWeightsCid,
            attester: msg.sender,
            timestamp: block.timestamp,
            exists: true
        });

        emit InferenceAttested(
            attestationId,
            inferenceRoot,
            modelWeightsCid,
            msg.sender,
            block.timestamp
        );

        return attestationId;
    }

    function verifyAttestation(bytes32 attestationId) external view returns (bool) {
        return attestations[attestationId].exists;
    }
}
