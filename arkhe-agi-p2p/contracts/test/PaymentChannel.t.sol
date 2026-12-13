// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import "../PaymentChannel.sol";

interface Vm {
    function prank(address msgSender) external;
    function deal(address who, uint256 newBalance) external;
    function warp(uint256 newTimestamp) external;
    function chainId(uint256 newChainId) external;
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function expectRevert(bytes4 revertSelector) external;
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function addr(uint256 privateKey) external returns (address);
}

/**
 * @dev Smart contract wallet that consumes >2300 gas in `receive()`, verifying
 *      that `withdraw()` works where `.transfer()` would fail.
 */
contract SmartContractWallet {
    uint256 public receivedTotal;
    uint256 public receiptCount;

    receive() external payable {
        receivedTotal += msg.value;
        receiptCount += 1;
    }

    function pull(PaymentChannel channel) external {
        channel.withdraw();
    }
}

/**
 * @dev Malicious wallet attempting reentrancy against `PaymentChannel.withdraw()`.
 */
contract ReentrantWallet {
    PaymentChannel public immutable target;
    bool public attempted;

    constructor(PaymentChannel _target) {
        target = _target;
    }

    receive() external payable {
        if (!attempted) {
            attempted = true;
            target.withdraw();
        }
    }

    function attack() external {
        target.withdraw();
    }
}

/**
 * @title PaymentChannelTest
 * @dev Foundry tests for collision-free channel creation, dispute-window
 *      settlement, cooperative close, pull withdrawals, reentrancy protection,
 *      and cross-language Rust (`arkhe-hyperspace-sdk`) voucher settlement.
 */
contract PaymentChannelTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    PaymentChannel internal channel;

    uint256 internal constant SENDER_PK =
        0x1111111111111111111111111111111111111111111111111111111111111111;
    uint256 internal constant RECIPIENT_PK =
        0x2222222222222222222222222222222222222222222222222222222222222222;

    address internal sender;
    address internal recipient;

    function setUp() public {
        channel = new PaymentChannel();
        sender = vm.addr(SENDER_PK);
        recipient = vm.addr(RECIPIENT_PK);
        vm.deal(sender, 10 ether);
        vm.deal(recipient, 1 ether);
    }

    function _signEthHash(uint256 pk, bytes32 messageHash) internal returns (bytes memory) {
        bytes32 ethSigned = keccak256(
            abi.encodePacked("\x19Ethereum Signed Message:\n32", messageHash)
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, ethSigned);
        return abi.encodePacked(r, s, v);
    }

    function testSameBlockChannelCreationDoesNotCollide() public {
        vm.prank(sender);
        bytes32 id1 = channel.openChannel{value: 1 ether}(recipient, 1 hours);

        vm.prank(sender);
        bytes32 id2 = channel.openChannel{value: 2 ether}(recipient, 1 hours);

        require(id1 != id2, "same-block channel IDs must not collide");
        (,, uint256 dep1,,,,,) = channel.channels(id1);
        (,, uint256 dep2,,,,,) = channel.channels(id2);
        require(dep1 == 1 ether && dep2 == 2 ether, "channel deposits must stay distinct");
    }

    function testChallengePeriodLowerBoundEnforced() public {
        vm.prank(sender);
        vm.expectRevert(PaymentChannel.ChallengePeriodTooShort.selector);
        channel.openChannel{value: 1 ether}(recipient, 0);

        vm.prank(sender);
        vm.expectRevert(PaymentChannel.ChallengePeriodTooShort.selector);
        channel.openChannel{value: 1 ether}(recipient, 1 hours - 1);
    }

    function testDisputeWindowAllowsRecipientSettlementBeforeFinalize() public {
        vm.prank(sender);
        bytes32 channelId = channel.openChannel{value: 1 ether}(recipient, 2 hours);

        // Sender tries to close early before recipient has settled on-chain
        vm.prank(sender);
        channel.initiateClose(channelId);

        // Finalizing before challenge period expires must revert
        vm.prank(sender);
        vm.expectRevert(PaymentChannel.ChallengePeriodActive.selector);
        channel.finalizeClose(channelId);

        // Recipient submits their latest signed voucher during the dispute window
        bytes32 settlementHash = channel.getSettlementHash(channelId, 0.7 ether, 3);
        bytes memory sig = _signEthHash(SENDER_PK, settlementHash);

        vm.prank(recipient);
        channel.settlePayment(channelId, 0.7 ether, 3, sig);

        // Advance past challenge period and finalize
        vm.warp(block.timestamp + 2 hours);
        vm.prank(sender);
        channel.finalizeClose(channelId);

        require(channel.pendingWithdrawals(recipient) == 0.7 ether, "recipient payout mismatch");
        require(channel.pendingWithdrawals(sender) == 0.3 ether, "sender refund mismatch");

        uint256 recipientBefore = recipient.balance;
        vm.prank(recipient);
        channel.withdraw();
        require(recipient.balance == recipientBefore + 0.7 ether, "recipient withdraw failed");
        require(channel.pendingWithdrawals(recipient) == 0, "pending withdrawal not cleared");
    }

    function testCooperativeDualSignedClose() public {
        vm.prank(sender);
        bytes32 channelId = channel.openChannel{value: 1 ether}(recipient, 1 days);

        bytes32 closeHash = channel.getCooperativeCloseHash(channelId, 0.4 ether, 1);
        bytes memory senderSig = _signEthHash(SENDER_PK, closeHash);
        bytes memory recipientSig = _signEthHash(RECIPIENT_PK, closeHash);

        channel.cooperativeClose(channelId, 0.4 ether, 1, senderSig, recipientSig);

        (,,,,,,, PaymentChannel.ChannelState state) = channel.channels(channelId);
        require(state == PaymentChannel.ChannelState.Closed, "channel should be closed");
        require(channel.pendingWithdrawals(recipient) == 0.4 ether, "payout mismatch");
        require(channel.pendingWithdrawals(sender) == 0.6 ether, "refund mismatch");
    }

    function testSmartContractWalletWithdrawalAndReentrancyProtection() public {
        SmartContractWallet wallet = new SmartContractWallet();
        vm.prank(sender);
        bytes32 channelId = channel.openChannel{value: 1 ether}(address(wallet), 1 hours);

        bytes32 settlementHash = channel.getSettlementHash(channelId, 0.5 ether, 1);
        bytes memory sig = _signEthHash(SENDER_PK, settlementHash);

        vm.prank(sender);
        channel.settlePayment(channelId, 0.5 ether, 1, sig);

        vm.prank(sender);
        channel.initiateClose(channelId);
        vm.warp(block.timestamp + 1 hours);
        vm.prank(sender);
        channel.finalizeClose(channelId);

        wallet.pull(channel);
        require(wallet.receivedTotal() == 0.5 ether, "smart wallet did not receive funds");
        require(wallet.receiptCount() == 1, "smart wallet receive hook did not run");

        // Reentrancy attack check
        ReentrantWallet attacker = new ReentrantWallet(channel);
        vm.prank(sender);
        bytes32 attackChan = channel.openChannel{value: 1 ether}(address(attacker), 1 hours);

        bytes32 attackHash = channel.getSettlementHash(attackChan, 0.25 ether, 1);
        bytes memory attackSig = _signEthHash(SENDER_PK, attackHash);
        vm.prank(sender);
        channel.settlePayment(attackChan, 0.25 ether, 1, attackSig);

        vm.prank(sender);
        channel.initiateClose(attackChan);
        vm.warp(block.timestamp + 1 hours);
        vm.prank(sender);
        channel.finalizeClose(attackChan);

        vm.expectRevert(PaymentChannel.WithdrawalFailed.selector);
        attacker.attack();
    }

    /**
     * @dev Verifies the exact cross-language voucher generated by Rust
     *      `arkhe-hyperspace-sdk::payment::tests::test_dual_signed_evm_voucher_and_cross_language_vector`.
     */
    function testCrossLanguageRustVoucherSettlesOnChain() public {
        address fixedContract = address(0x0000000000000000000000000000000000005000);
        address fixedRecipient = address(0x0000000000000000000000000000000000000B0b);
        vm.chainId(31337);
        vm.etch(fixedContract, address(channel).code);
        PaymentChannel pinned = PaymentChannel(fixedContract);

        require(
            sender == address(0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A),
            "sender address vector mismatch"
        );

        vm.prank(sender);
        bytes32 channelId = pinned.openChannel{value: 1 ether}(fixedRecipient, 1 hours);

        bytes32 expectedChannelId =
            0x186577e0f071792b847c42bd0f3c6c96c59a172013cbae243eff69288a3e6d60;
        require(channelId == expectedChannelId, "channelId vector mismatch");

        bytes32 expectedSettlementHash =
            0xfc9e26be79e59bbc4f64302a5d441e06f4ac9cbaf33e104edd6fb181cfb39069;
        require(
            pinned.getSettlementHash(channelId, 0.25 ether, 1) == expectedSettlementHash,
            "settlementHash vector mismatch"
        );

        bytes memory rustVoucherSig =
            hex"44c3a480ed989f2630e87095f8e89392a48f30685a489f88883a04c781ce68c550cce6f1e72899c6071b3c6d05f43f9fca01c3a8fde23dfefa5b7e89b3d736a11b";

        vm.prank(fixedRecipient);
        pinned.settlePayment(channelId, 0.25 ether, 1, rustVoucherSig);

        (,,, uint256 settledAmount, uint256 settledNonce,,,) = pinned.channels(channelId);
        require(settledAmount == 0.25 ether, "settledAmount mismatch");
        require(settledNonce == 1, "settledNonce mismatch");
    }
}
