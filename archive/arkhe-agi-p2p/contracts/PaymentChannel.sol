// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/**
 * @title PaymentChannel
 * @dev Streaming micropayment channels inspired by Hyperspace settlement.
 *
 *      Security properties:
 *      - `channelId` is derived from `address(this)`, `block.chainid`,
 *        `msg.sender`, `recipient`, and a monotonic `channelNonce` to prevent
 *        same-block collisions.
 *      - Unilateral closes require `initiateClose` followed by a non-zero
 *        dispute window (`>= MIN_CHALLENGE_PERIOD`) before `finalizeClose`,
 *        allowing the recipient to submit their latest signed voucher via
 *        `settlePayment`.
 *      - Optional dual-signed `cooperativeClose` settles immediately when both
 *        parties sign the final state.
 *      - Payouts and refunds use pull-based `pendingWithdrawals` and a
 *        reentrancy-guarded `withdraw()` function compatible with smart
 *        contract wallets.
 */
contract PaymentChannel {
    enum ChannelState {
        Open,
        Closing,
        Closed
    }

    struct Channel {
        address sender;
        address recipient;
        uint256 deposit;
        uint256 settledAmount;
        uint256 nonce;
        uint256 challengePeriod;
        uint256 closeInitiatedAt;
        ChannelState state;
    }

    /// @dev Minimum dispute window to prevent zero-duration close bypasses.
    uint256 public constant MIN_CHALLENGE_PERIOD = 1 hours;

    /// @dev secp256k1 curve order N / 2 (EIP-2 low-s malleability guard).
    uint256 private constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @dev Domain typehash for dual-signed cooperative closes.
    bytes32 public constant COOPERATIVE_CLOSE_TYPEHASH = keccak256(
        "CooperativeClose(address verifyingContract,uint256 chainId,bytes32 channelId,uint256 amount,uint256 nonce)"
    );

    uint256 public channelNonce;
    bool private _locked;

    mapping(bytes32 => Channel) public channels;
    mapping(address => uint256) public pendingWithdrawals;

    error ZeroDeposit();
    error InvalidRecipient();
    error ChallengePeriodTooShort();
    error ChannelNotFound();
    error ChannelAlreadyClosed();
    error ChannelNotOpen();
    error CloseNotInitiated();
    error ChallengePeriodActive();
    error Unauthorized();
    error ExceedsDeposit();
    error AmountCannotDecrease();
    error StaleNonce();
    error InvalidSignatureLength();
    error MalleableSignature();
    error InvalidSignatureV();
    error InvalidSignature();
    error NothingToWithdraw();
    error WithdrawalFailed();
    error Reentrancy();

    event ChannelOpened(
        bytes32 indexed channelId,
        address indexed sender,
        address indexed recipient,
        uint256 deposit,
        uint256 challengePeriod
    );
    event ChannelSettled(bytes32 indexed channelId, uint256 settledAmount, uint256 nonce);
    event ChannelCloseInitiated(
        bytes32 indexed channelId,
        address indexed initiator,
        uint256 challengeDeadline
    );
    event ChannelClosed(bytes32 indexed channelId, uint256 payout, uint256 refund);
    event Withdrawn(address indexed account, uint256 amount);

    modifier nonReentrant() {
        if (_locked) revert Reentrancy();
        _locked = true;
        _;
        _locked = false;
    }

    function openChannel(address recipient, uint256 challengePeriod)
        external
        payable
        returns (bytes32)
    {
        if (msg.value == 0) revert ZeroDeposit();
        if (recipient == address(0) || recipient == msg.sender) revert InvalidRecipient();
        if (challengePeriod < MIN_CHALLENGE_PERIOD) revert ChallengePeriodTooShort();

        uint256 seq = ++channelNonce;
        bytes32 channelId = keccak256(
            abi.encode(address(this), block.chainid, msg.sender, recipient, seq)
        );

        channels[channelId] = Channel({
            sender: msg.sender,
            recipient: recipient,
            deposit: msg.value,
            settledAmount: 0,
            nonce: 0,
            challengePeriod: challengePeriod,
            closeInitiatedAt: 0,
            state: ChannelState.Open
        });

        emit ChannelOpened(channelId, msg.sender, recipient, msg.value, challengePeriod);
        return channelId;
    }

    function getSettlementHash(bytes32 channelId, uint256 amount, uint256 nonce)
        public
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(address(this), block.chainid, channelId, amount, nonce));
    }

    function getCooperativeCloseHash(bytes32 channelId, uint256 amount, uint256 nonce)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                COOPERATIVE_CLOSE_TYPEHASH,
                address(this),
                block.chainid,
                channelId,
                amount,
                nonce
            )
        );
    }

    function _toEthSignedMessageHash(bytes32 messageHash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", messageHash));
    }

    function _recoverSigner(bytes32 ethSignedMessageHash, bytes calldata signature)
        internal
        pure
        returns (address)
    {
        if (signature.length != 65) revert InvalidSignatureLength();
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }
        if (uint256(s) > SECP256K1_HALF_N) revert MalleableSignature();
        if (v != 27 && v != 28) revert InvalidSignatureV();
        address signer = ecrecover(ethSignedMessageHash, v, r, s);
        if (signer == address(0)) revert InvalidSignature();
        return signer;
    }

    function settlePayment(
        bytes32 channelId,
        uint256 amount,
        uint256 nonce,
        bytes calldata signature
    ) external {
        Channel storage chan = channels[channelId];
        if (chan.sender == address(0)) revert ChannelNotFound();
        if (chan.state == ChannelState.Closed) revert ChannelAlreadyClosed();
        if (msg.sender != chan.sender && msg.sender != chan.recipient) revert Unauthorized();
        if (amount > chan.deposit) revert ExceedsDeposit();
        if (amount < chan.settledAmount) revert AmountCannotDecrease();
        if (nonce <= chan.nonce) revert StaleNonce();

        bytes32 settlementHash = getSettlementHash(channelId, amount, nonce);
        bytes32 ethSignedMessageHash = _toEthSignedMessageHash(settlementHash);
        address recovered = _recoverSigner(ethSignedMessageHash, signature);
        if (recovered != chan.sender) revert InvalidSignature();

        chan.settledAmount = amount;
        chan.nonce = nonce;

        emit ChannelSettled(channelId, amount, nonce);
    }

    function initiateClose(bytes32 channelId) external {
        Channel storage chan = channels[channelId];
        if (chan.sender == address(0)) revert ChannelNotFound();
        if (chan.state != ChannelState.Open) revert ChannelNotOpen();
        if (msg.sender != chan.sender && msg.sender != chan.recipient) revert Unauthorized();

        chan.state = ChannelState.Closing;
        chan.closeInitiatedAt = block.timestamp;

        emit ChannelCloseInitiated(channelId, msg.sender, block.timestamp + chan.challengePeriod);
    }

    function finalizeClose(bytes32 channelId) external {
        Channel storage chan = channels[channelId];
        if (chan.sender == address(0)) revert ChannelNotFound();
        if (chan.state != ChannelState.Closing) revert CloseNotInitiated();
        if (msg.sender != chan.sender && msg.sender != chan.recipient) revert Unauthorized();
        if (block.timestamp < chan.closeInitiatedAt + chan.challengePeriod) {
            revert ChallengePeriodActive();
        }

        _finalizePayouts(channelId, chan);
    }

    function cooperativeClose(
        bytes32 channelId,
        uint256 amount,
        uint256 nonce,
        bytes calldata senderSignature,
        bytes calldata recipientSignature
    ) external {
        Channel storage chan = channels[channelId];
        if (chan.sender == address(0)) revert ChannelNotFound();
        if (chan.state == ChannelState.Closed) revert ChannelAlreadyClosed();
        if (amount > chan.deposit) revert ExceedsDeposit();
        if (amount < chan.settledAmount) revert AmountCannotDecrease();
        if (nonce <= chan.nonce) revert StaleNonce();

        bytes32 closeHash = getCooperativeCloseHash(channelId, amount, nonce);
        bytes32 ethSignedMessageHash = _toEthSignedMessageHash(closeHash);
        if (_recoverSigner(ethSignedMessageHash, senderSignature) != chan.sender) {
            revert InvalidSignature();
        }
        if (_recoverSigner(ethSignedMessageHash, recipientSignature) != chan.recipient) {
            revert InvalidSignature();
        }

        chan.settledAmount = amount;
        chan.nonce = nonce;

        _finalizePayouts(channelId, chan);
    }

    function _finalizePayouts(bytes32 channelId, Channel storage chan) internal {
        chan.state = ChannelState.Closed;
        uint256 payout = chan.settledAmount;
        uint256 refund = chan.deposit - payout;

        if (payout > 0) {
            pendingWithdrawals[chan.recipient] += payout;
        }
        if (refund > 0) {
            pendingWithdrawals[chan.sender] += refund;
        }

        emit ChannelClosed(channelId, payout, refund);
    }

    function withdraw() external nonReentrant {
        uint256 amount = pendingWithdrawals[msg.sender];
        if (amount == 0) revert NothingToWithdraw();

        pendingWithdrawals[msg.sender] = 0;
        (bool ok,) = payable(msg.sender).call{value: amount}("");
        if (!ok) revert WithdrawalFailed();

        emit Withdrawn(msg.sender, amount);
    }
}
