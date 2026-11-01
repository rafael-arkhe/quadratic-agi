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

    function settlePayment(bytes32 channelId, uint256 amount, uint256 nonce) external {
        Channel storage chan = channels[channelId];
        require(!chan.closed, "Channel closed");
        require(msg.sender == chan.sender || msg.sender == chan.recipient, "Unauthorized");
        require(amount <= chan.deposit, "Exceeds deposit");
        require(nonce > chan.nonce, "Stale nonce");

        chan.settledAmount = amount;
        chan.nonce = nonce;

        emit ChannelSettled(channelId, amount, nonce);
    }

    function closeChannel(bytes32 channelId) external {
        Channel storage chan = channels[channelId];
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
