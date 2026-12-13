// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/**
 * @title Governance
 * @dev BFT multi-agent consensus and proposal ratification (OpenCLAW-P2P).
 *
 *      Security properties:
 *      - Only registered validators with positive voting weight may create,
 *        vote on, or finalize proposals.
 *      - Quorum threshold is enforced by the contract (`quorumThreshold`),
 *        never supplied by callers.
 *      - `proposalId` is derived from `address(this)`, `block.chainid`,
 *        `msg.sender`, `proposalHash`, and a monotonic `proposalNonce` to
 *        prevent same-block collisions and cross-chain replay.
 */
contract Governance {
    enum Status {
        Pending,
        Passed,
        Rejected
    }

    struct Proposal {
        bytes32 proposalHash;
        string description;
        uint256 votesFor;
        uint256 votesAgainst;
        uint256 deadline;
        Status status;
        bool exists;
    }

    uint256 public immutable quorumThreshold;
    uint256 public totalVotingWeight;
    uint256 public proposalNonce;

    mapping(address => uint256) public validatorWeight;
    mapping(bytes32 => Proposal) public proposals;
    mapping(bytes32 => mapping(address => bool)) public hasVoted;

    error NotValidator();
    error ZeroAddress();
    error EmptyValidatorSet();
    error LengthMismatch();
    error DuplicateValidator();
    error ZeroWeight();
    error InvalidQuorumThreshold();
    error InvalidVotingPeriod();
    error ProposalNotFound();
    error ProposalNotPending();
    error ProposalExpired();
    error AlreadyVoted();
    error CannotFinalizeYet();

    event ValidatorRegistered(address indexed validator, uint256 weight);
    event ProposalCreated(
        bytes32 indexed proposalId,
        address indexed proposer,
        bytes32 indexed proposalHash,
        string description,
        uint256 deadline
    );
    event VoteCast(bytes32 indexed proposalId, address indexed voter, bool approve, uint256 weight);
    event ProposalFinalized(bytes32 indexed proposalId, Status status);

    modifier onlyValidator() {
        if (validatorWeight[msg.sender] == 0) revert NotValidator();
        _;
    }

    constructor(
        address[] memory initialValidators,
        uint256[] memory initialWeights,
        uint256 initialQuorumThreshold
    ) {
        uint256 count = initialValidators.length;
        if (count == 0) revert EmptyValidatorSet();
        if (count != initialWeights.length) revert LengthMismatch();

        uint256 totalWeight = 0;
        for (uint256 i = 0; i < count; i++) {
            address validator = initialValidators[i];
            uint256 weight = initialWeights[i];
            if (validator == address(0)) revert ZeroAddress();
            if (weight == 0) revert ZeroWeight();
            if (validatorWeight[validator] != 0) revert DuplicateValidator();

            validatorWeight[validator] = weight;
            totalWeight += weight;
            emit ValidatorRegistered(validator, weight);
        }

        if (initialQuorumThreshold == 0 || initialQuorumThreshold > totalWeight) {
            revert InvalidQuorumThreshold();
        }

        totalVotingWeight = totalWeight;
        quorumThreshold = initialQuorumThreshold;
    }

    function createProposal(
        bytes32 proposalHash,
        string calldata description,
        uint256 votingPeriod
    ) external onlyValidator returns (bytes32) {
        if (votingPeriod == 0) revert InvalidVotingPeriod();

        uint256 nonce = ++proposalNonce;
        bytes32 proposalId = keccak256(
            abi.encode(address(this), block.chainid, msg.sender, proposalHash, nonce)
        );

        uint256 deadline = block.timestamp + votingPeriod;
        proposals[proposalId] = Proposal({
            proposalHash: proposalHash,
            description: description,
            votesFor: 0,
            votesAgainst: 0,
            deadline: deadline,
            status: Status.Pending,
            exists: true
        });

        emit ProposalCreated(proposalId, msg.sender, proposalHash, description, deadline);
        return proposalId;
    }

    function vote(bytes32 proposalId, bool approve) external onlyValidator {
        Proposal storage p = proposals[proposalId];
        if (!p.exists) revert ProposalNotFound();
        if (p.status != Status.Pending) revert ProposalNotPending();
        if (block.timestamp > p.deadline) revert ProposalExpired();
        if (hasVoted[proposalId][msg.sender]) revert AlreadyVoted();

        uint256 weight = validatorWeight[msg.sender];
        hasVoted[proposalId][msg.sender] = true;
        if (approve) {
            p.votesFor += weight;
        } else {
            p.votesAgainst += weight;
        }

        emit VoteCast(proposalId, msg.sender, approve, weight);
    }

    function finalizeProposal(bytes32 proposalId) external onlyValidator {
        Proposal storage p = proposals[proposalId];
        if (!p.exists) revert ProposalNotFound();
        if (p.status != Status.Pending) revert ProposalNotPending();
        if (block.timestamp <= p.deadline && p.votesFor < quorumThreshold) {
            revert CannotFinalizeYet();
        }

        if (p.votesFor >= quorumThreshold) {
            p.status = Status.Passed;
        } else {
            p.status = Status.Rejected;
        }

        emit ProposalFinalized(proposalId, p.status);
    }
}
