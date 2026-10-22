use arkhe_jules_core::ContentHash;

const DOMAIN_LEAF: u8 = 0x00;
const DOMAIN_NODE: u8 = 0x01;
const DOMAIN_ROOT: u8 = 0x02;
const DOMAIN_BAG: u8 = 0x03;

fn hash_leaf(leaf: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&[DOMAIN_LEAF]);
    h.update(leaf);
    *h.finalize().as_bytes()
}

fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&[DOMAIN_NODE]);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

fn hash_bag(size: u64, acc: Option<&[u8; 32]>, p: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&[DOMAIN_BAG]);
    h.update(&size.to_be_bytes());
    match acc {
        None => { h.update(&[0x00]); },
        Some(a) => {
            h.update(&[0x01]);
            h.update(a);
        }
    }
    h.update(p);
    *h.finalize().as_bytes()
}

fn hash_root(size: u64, bagged: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&[DOMAIN_ROOT]);
    h.update(&size.to_be_bytes());
    h.update(bagged);
    *h.finalize().as_bytes()
}

pub struct Mmr {
    peaks: Vec<Option<[u8; 32]>>,
    leaves: Vec<[u8; 32]>,
}

impl Mmr {
    pub fn new() -> Self { Self { peaks: Vec::new(), leaves: Vec::new() } }

    pub fn append(&mut self, leaf: ContentHash) -> ContentHash {
        let mut current = hash_leaf(leaf.as_bytes());
        let mut height = 0;
        while height < self.peaks.len() && self.peaks[height].is_some() {
            let left = self.peaks[height].take().unwrap();
            current = hash_node(&left, &current);
            height += 1;
        }
        if height >= self.peaks.len() {
            self.peaks.resize(height + 1, None);
        }
        self.peaks[height] = Some(current);
        self.leaves.push(*leaf.as_bytes());
        self.root()
    }

    pub fn root(&self) -> ContentHash {
        let size = self.leaves.len() as u64;
        let mut acc: Option<[u8; 32]> = None;
        for p in self.peaks.iter().flatten() {
            acc = Some(hash_bag(size, acc.as_ref(), p));
        }
        ContentHash(match acc {
            None => [0u8; 32],
            Some(b) => hash_root(size, &b),
        })
    }

    pub fn len(&self) -> usize { self.leaves.len() }
    pub fn is_empty(&self) -> bool { self.leaves.is_empty() }
}

impl Default for Mmr {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tamper_at_every_position() {
        for n in [3u8, 5, 7] {
            let base: Vec<[u8; 32]> = (1..=n).map(|i| { let mut l=[0u8;32]; l[31]=i; l }).collect();
            let mut m = Mmr::new();
            for l in &base { m.append(ContentHash(*l)); }
            let good = m.root();
            for pos in 0..base.len() {
                let mut altered = base.clone();
                altered[pos][31] ^= 0xFF;
                let mut m2 = Mmr::new();
                for l in &altered { m2.append(ContentHash(*l)); }
                assert_ne!(m2.root(), good, "n={n} tamper pos={pos}");
            }
        }
    }
}
