use arkhe_core::Digest32;

/// Adversarial Chaos & Mutation Harness
/// Facilitates injecting bit-flips, packet delays, partition simulation,
/// and replay payloads into testing pipelines.
pub struct AdversarialMutator;

impl AdversarialMutator {
    /// Mutates exactly 1 byte in the payload at the specified position.
    pub fn flip_byte(data: &[u8], offset: usize) -> Vec<u8> {
        let mut mutated = data.to_vec();
        if !mutated.is_empty() {
            let idx = offset % mutated.len();
            mutated[idx] ^= 0xFF;
        }
        mutated
    }

    /// Truncates the payload by n bytes.
    pub fn truncate(data: &[u8], bytes_to_remove: usize) -> Vec<u8> {
        if bytes_to_remove >= data.len() {
            Vec::new()
        } else {
            data[..data.len() - bytes_to_remove].to_vec()
        }
    }

    /// Simulates replay attacks by duplicating an existing token or digest.
    pub fn forge_replay(original: &Digest32) -> Digest32 {
        *original
    }
}

pub struct ChaosHarness {
    pub partition_active: bool,
    pub dropped_packets_count: usize,
}

impl ChaosHarness {
    pub fn new() -> Self {
        Self {
            partition_active: false,
            dropped_packets_count: 0,
        }
    }

    pub fn trigger_network_partition(&mut self) {
        self.partition_active = true;
    }

    pub fn heal_network_partition(&mut self) {
        self.partition_active = false;
    }

    pub fn should_drop_packet(&mut self) -> bool {
        if self.partition_active {
            self.dropped_packets_count += 1;
            true
        } else {
            false
        }
    }
}

impl Default for ChaosHarness {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_adversarial_mutator_byte_flip() {
        let input = b"valid_chunk_bytes";
        let mutated = AdversarialMutator::flip_byte(input, 0);
        assert_ne!(input.to_vec(), mutated);
        assert_eq!(input.len(), mutated.len());
    }

    #[test]
    fn test_chaos_harness_partition() {
        let mut chaos = ChaosHarness::new();
        assert!(!chaos.should_drop_packet());
        chaos.trigger_network_partition();
        assert!(chaos.should_drop_packet());
        assert_eq!(chaos.dropped_packets_count, 1);
        chaos.heal_network_partition();
        assert!(!chaos.should_drop_packet());
    }
}
