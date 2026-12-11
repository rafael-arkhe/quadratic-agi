use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentChannel {
    pub channel_id: Digest32,
    pub sender: String,
    pub recipient: String,
    pub total_deposit: u64,
    pub settled_amount: u64,
    pub nonce: u64,
    pub is_closed: bool,
}

impl PaymentChannel {
    pub fn new(sender: String, recipient: String, deposit: u64) -> Self {
        let channel_id =
            arkhe_core::hash_blake3(format!("{}:{}:{}", sender, recipient, deposit).as_bytes());
        Self {
            channel_id,
            sender,
            recipient,
            total_deposit: deposit,
            settled_amount: 0,
            nonce: 0,
            is_closed: false,
        }
    }

    pub fn stream_payment(&mut self, amount: u64) -> Result<StreamingSettlement, ChannelError> {
        if self.is_closed {
            return Err(ChannelError::ChannelClosed);
        }
        if self.settled_amount + amount > self.total_deposit {
            return Err(ChannelError::InsufficientFunds);
        }
        self.settled_amount += amount;
        self.nonce += 1;

        let payload = format!("{}:{}:{}", self.channel_id, self.settled_amount, self.nonce);
        let settlement_digest = arkhe_core::hash_blake3(payload.as_bytes());

        Ok(StreamingSettlement {
            channel_id: self.channel_id,
            cumulative_amount: self.settled_amount,
            nonce: self.nonce,
            settlement_digest,
        })
    }

    pub fn close(&mut self) {
        self.is_closed = true;
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingSettlement {
    pub channel_id: Digest32,
    pub cumulative_amount: u64,
    pub nonce: u64,
    pub settlement_digest: Digest32,
}

#[derive(thiserror::Error, Debug)]
pub enum ChannelError {
    #[error("O canal está fechado")]
    ChannelClosed,
    #[error("Saldo insuficiente no canal")]
    InsufficientFunds,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_streaming_payment() {
        let mut chan = PaymentChannel::new("agent_alice".into(), "worker_bob".into(), 1000);
        let s1 = chan.stream_payment(200).unwrap();
        assert_eq!(s1.cumulative_amount, 200);
        let s2 = chan.stream_payment(300).unwrap();
        assert_eq!(s2.cumulative_amount, 500);
        assert_eq!(s2.nonce, 2);
    }
}
