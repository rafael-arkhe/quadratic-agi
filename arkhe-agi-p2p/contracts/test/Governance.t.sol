// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import "../Governance.sol";

interface Vm {
    function prank(address msgSender) external;
    function warp(uint256 newTimestamp) external;
    function expectRevert(bytes4 revertSelector) external;
}

/**
 * @title GovernanceTest
 * @dev Foundry unit and fuzz tests verifying weighted validator membership,
 *      contract-enforced quorum threshold, and collision-free proposal IDs.
 */
contract GovernanceTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    Governance internal gov;
    address internal v1 = address(0x1001);
    address internal v2 = address(0x1002);
    address internal v3 = address(0x1003);
    address internal outsider = address(0xBAD);

    function setUp() public {
        address[] memory validators = new address[](3);
        validators[0] = v1;
        validators[1] = v2;
        validators[2] = v3;

        uint256[] memory weights = new uint256[](3);
        weights[0] = 30;
        weights[1] = 40;
        weights[2] = 30;

        // Total weight = 100, quorum = 67
        gov = new Governance(validators, weights, 67);
    }

    function testWeightedVotingAndQuorumRatification() public {
        vm.prank(v1);
        bytes32 proposalId = gov.createProposal(keccak256("upgrade-v2"), "Upgrade protocol", 1 days);

        vm.prank(v1);
        gov.vote(proposalId, true); // 30 < 67

        // Cannot finalize early before quorum or deadline
        vm.prank(v1);
        vm.expectRevert(Governance.CannotFinalizeYet.selector);
        gov.finalizeProposal(proposalId);

        vm.prank(v2);
        gov.vote(proposalId, true); // 30 + 40 = 70 >= 67

        vm.prank(v3);
        gov.finalizeProposal(proposalId);

        (,, uint256 votesFor, uint256 votesAgainst,, Governance.Status status, bool exists) =
            gov.proposals(proposalId);
        require(exists, "proposal should exist");
        require(votesFor == 70, "votesFor should be 70");
        require(votesAgainst == 0, "votesAgainst should be 0");
        require(status == Governance.Status.Passed, "proposal should pass");
    }

    function testProposalFailsBelowStoredQuorumThreshold() public {
        vm.prank(v1);
        bytes32 proposalId = gov.createProposal(keccak256("low-turnout"), "Low turnout", 1 days);

        vm.prank(v1);
        gov.vote(proposalId, true); // 30

        vm.prank(v3);
        gov.vote(proposalId, true); // 30 + 30 = 60 < 67

        vm.warp(block.timestamp + 1 days + 1);

        vm.prank(v2);
        gov.finalizeProposal(proposalId);

        (,,,,, Governance.Status status,) = gov.proposals(proposalId);
        require(status == Governance.Status.Rejected, "proposal below quorum must be rejected");
    }

    function testSameBlockProposalIdsDoNotCollide() public {
        bytes32 payloadHash = keccak256("same-block-proposal");

        vm.prank(v1);
        bytes32 id1 = gov.createProposal(payloadHash, "First", 1 days);

        vm.prank(v1);
        bytes32 id2 = gov.createProposal(payloadHash, "Second", 1 days);

        require(id1 != id2, "same-block proposal IDs must not collide");

        vm.prank(v1);
        gov.vote(id1, true);

        (,, uint256 votesFor1,,,,) = gov.proposals(id1);
        (,, uint256 votesFor2,,,,) = gov.proposals(id2);
        require(votesFor1 == 30 && votesFor2 == 0, "proposals must remain isolated");
    }

    function testDoubleVoteAndExpiredVoteRejected() public {
        vm.prank(v1);
        bytes32 proposalId = gov.createProposal(keccak256("double-vote"), "Test", 1 hours);

        vm.prank(v1);
        gov.vote(proposalId, true);

        vm.prank(v1);
        vm.expectRevert(Governance.AlreadyVoted.selector);
        gov.vote(proposalId, true);

        vm.warp(block.timestamp + 1 hours + 1);
        vm.prank(v2);
        vm.expectRevert(Governance.ProposalExpired.selector);
        gov.vote(proposalId, true);
    }

    function testNonValidatorCannotCreateVoteOrFinalize() public {
        vm.prank(outsider);
        vm.expectRevert(Governance.NotValidator.selector);
        gov.createProposal(keccak256("sybil"), "Sybil proposal", 1 days);

        vm.prank(v1);
        bytes32 proposalId = gov.createProposal(keccak256("valid"), "Valid", 1 days);

        vm.prank(outsider);
        vm.expectRevert(Governance.NotValidator.selector);
        gov.vote(proposalId, true);

        vm.warp(block.timestamp + 2 days);
        vm.prank(outsider);
        vm.expectRevert(Governance.NotValidator.selector);
        gov.finalizeProposal(proposalId);
    }

    function testFuzzNonValidatorCannotVoteOrFinalize(address caller) public {
        if (gov.validatorWeight(caller) > 0) {
            return;
        }

        vm.prank(v1);
        bytes32 proposalId = gov.createProposal(keccak256("fuzz-proposal"), "Fuzz", 1 days);

        vm.prank(caller);
        vm.expectRevert(Governance.NotValidator.selector);
        gov.createProposal(keccak256("sybil-fuzz"), "Sybil", 1 days);

        vm.prank(caller);
        vm.expectRevert(Governance.NotValidator.selector);
        gov.vote(proposalId, true);

        vm.warp(block.timestamp + 2 days);
        vm.prank(caller);
        vm.expectRevert(Governance.NotValidator.selector);
        gov.finalizeProposal(proposalId);
    }
}
