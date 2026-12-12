// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/**
 * @title PaymentChannel
 * @dev Streaming micropayment channels inspired by Hyperspace settlement.
 */
contract PaymentChannel {
    struct Channel {
        address sender;
        address recipient;
        uint256 deposit;
        uint256 settledAmount;
        uint256 nonce;
        bool closed;
    }

    mapping(bytes32 => Channel) public channels;

    event ChannelOpened(bytes32 indexed channelId, address indexed sender, address indexed recipient, uint256 deposit);
    event ChannelSettled(bytes32 indexed channelId, uint256 settledAmount, uint256 nonce);
    event ChannelClosed(bytes32 indexed channelId);

    function openChannel(address recipient) external payable returns (bytes32) {
        require(msg.value > 0, "Deposit must be > 0");
        bytes32 channelId = keccak256(abi.encodePacked(msg.sender, recipient, block.timestamp));

        channels[channelId] = Channel({
            sender: msg.sender,
            recipient: recipient,
            deposit: msg.value,
            settledAmount: 0,
            nonce: 0,
            closed: false
        });

        emit ChannelOpened(channelId, msg.sender, recipient, msg.value);
        return channelId;
    }

    // secp256k1 curve order N / 2 (EIP-2 low-s malleability guard)
    uint256 private constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    function getSettlementHash(
        bytes32 channelId,
        uint256 amount,
        uint256 nonce
    ) public view returns (bytes32) {
        return keccak256(abi.encode(address(this), block.chainid, channelId, amount, nonce));
    }

    function _recoverSigner(bytes32 ethSignedMessageHash, bytes calldata signature)
        internal
        pure
        returns (address)
    {
        require(signature.length == 65, "Invalid signature length");
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }
        require(uint256(s) <= SECP256K1_HALF_N, "Malleable signature");
        require(v == 27 || v == 28, "Invalid signature v");
        address signer = ecrecover(ethSignedMessageHash, v, r, s);
        require(signer != address(0), "Invalid signature");
        return signer;
    }

    function settlePayment(
        bytes32 channelId,
        uint256 amount,
        uint256 nonce,
        bytes calldata signature
    ) external {
        Channel storage chan = channels[channelId];
        require(chan.sender != address(0), "Channel does not exist");
        require(!chan.closed, "Channel closed");
        require(msg.sender == chan.sender || msg.sender == chan.recipient, "Unauthorized");
        require(amount <= chan.deposit, "Exceeds deposit");
        require(amount >= chan.settledAmount, "Amount cannot decrease");
        require(nonce > chan.nonce, "Stale nonce");

        bytes32 settlementHash = getSettlementHash(channelId, amount, nonce);
        bytes32 ethSignedMessageHash = keccak256(
            abi.encodePacked("\x19Ethereum Signed Message:\n32", settlementHash)
        );
        address recovered = _recoverSigner(ethSignedMessageHash, signature);
        require(recovered == chan.sender, "Invalid sender signature");

        chan.settledAmount = amount;
        chan.nonce = nonce;

        emit ChannelSettled(channelId, amount, nonce);
    }

    function closeChannel(bytes32 channelId) external {
        Channel storage chan = channels[channelId];
        require(chan.sender != address(0), "Channel does not exist");
        require(!chan.closed, "Already closed");
        require(msg.sender == chan.sender || msg.sender == chan.recipient, "Unauthorized");

        chan.closed = true;
        uint256 payout = chan.settledAmount;
        uint256 refund = chan.deposit - payout;

        if (payout > 0) {
            payable(chan.recipient).transfer(payout);
        }
        if (refund > 0) {
            payable(chan.sender).transfer(refund);
        }

        emit ChannelClosed(channelId);
    }
}
