// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/**
 * @title Governance
 * @dev BFT multi-agent consensus and proposal ratification (OpenCLAW-P2P).
 */
contract Governance {
    enum Status { Pending, Passed, Rejected }

    struct Proposal {
        bytes32 proposalHash;
        string description;
        uint256 votesFor;
        uint256 votesAgainst;
        uint256 deadline;
        Status status;
    }

    mapping(bytes32 => Proposal) public proposals;
    mapping(bytes32 => mapping(address => bool)) public hasVoted;

    event ProposalCreated(bytes32 indexed proposalId, string description, uint256 deadline);
    event VoteCast(bytes32 indexed proposalId, address indexed voter, bool approve);
    event ProposalFinalized(bytes32 indexed proposalId, Status status);

    function createProposal(bytes32 proposalHash, string calldata description, uint256 votingPeriod) external returns (bytes32) {
        bytes32 proposalId = keccak256(abi.encodePacked(proposalHash, msg.sender, block.timestamp));
        proposals[proposalId] = Proposal({
            proposalHash: proposalHash,
            description: description,
            votesFor: 0,
            votesAgainst: 0,
            deadline: block.timestamp + votingPeriod,
            status: Status.Pending
        });

        emit ProposalCreated(proposalId, description, block.timestamp + votingPeriod);
        return proposalId;
    }

    function vote(bytes32 proposalId, bool approve) external {
        Proposal storage p = proposals[proposalId];
        require(p.status == Status.Pending, "Not pending");
        require(block.timestamp <= p.deadline, "Expired");
        require(!hasVoted[proposalId][msg.sender], "Already voted");

        hasVoted[proposalId][msg.sender] = true;
        if (approve) {
            p.votesFor += 1;
        } else {
            p.votesAgainst += 1;
        }

        emit VoteCast(proposalId, msg.sender, approve);
    }

    function finalizeProposal(bytes32 proposalId, uint256 quorumThreshold) external {
        Proposal storage p = proposals[proposalId];
        require(p.status == Status.Pending, "Already finalized");
        require(block.timestamp > p.deadline || p.votesFor >= quorumThreshold, "Cannot finalize yet");

        if (p.votesFor >= quorumThreshold) {
            p.status = Status.Passed;
        } else {
            p.status = Status.Rejected;
        }

        emit ProposalFinalized(proposalId, p.status);
    }
}
