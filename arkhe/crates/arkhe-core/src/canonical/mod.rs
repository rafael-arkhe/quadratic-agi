use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CborValue {
    Unsigned(u64),
    Negative(i64), // -1 to -2^64
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(BTreeMap<CborValue, CborValue>),
    Bool(bool),
    Null,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Error {
    ResourceLimitExceeded,
    UnexpectedEof,
    InvalidEncoding,
    ForbiddenType,
    DuplicateKey,
    NotShortestEncoding,
    NonCanonicalMapOrder,
    TrailingBytes,
}

pub struct DecoderConfig {
    pub max_total_input_bytes: u64,
    pub max_bytes_per_string: u64,
    pub max_collection_members: u64,
    pub max_nesting_depth: u32,
    pub max_item_budget: u64,
}

impl Default for DecoderConfig {
    fn default() -> Self {
        Self {
            max_total_input_bytes: 1024 * 1024,
            max_bytes_per_string: 512 * 1024,
            max_collection_members: 4096,
            max_nesting_depth: 64,
            max_item_budget: 1_000_000,
        }
    }
}

pub fn encode(value: &CborValue) -> Vec<u8> {
    let mut out = Vec::new();
    encode_value(value, &mut out);
    out
}

fn encode_value(value: &CborValue, out: &mut Vec<u8>) {
    match value {
        CborValue::Unsigned(v) => encode_type_and_val(0, *v, out),
        CborValue::Negative(v) => {
            let encoded = (-1 - *v) as u64;
            encode_type_and_val(1, encoded, out)
        }
        CborValue::Bytes(v) => {
            encode_type_and_val(2, v.len() as u64, out);
            out.extend_from_slice(v);
        }
        CborValue::Text(v) => {
            encode_type_and_val(3, v.len() as u64, out);
            out.extend_from_slice(v.as_bytes());
        }
        CborValue::Array(arr) => {
            encode_type_and_val(4, arr.len() as u64, out);
            for item in arr {
                encode_value(item, out);
            }
        }
        CborValue::Map(map) => {
            encode_type_and_val(5, map.len() as u64, out);

            let mut entries: Vec<(Vec<u8>, Vec<u8>)> = map
                .iter()
                .map(|(k, v)| {
                    let mut ek = Vec::new();
                    let mut ev = Vec::new();
                    encode_value(k, &mut ek);
                    encode_value(v, &mut ev);
                    (ek, ev)
                })
                .collect();

            entries.sort_by(|a, b| {
                let len_cmp = a.0.len().cmp(&b.0.len());
                if len_cmp == std::cmp::Ordering::Equal {
                    a.0.cmp(&b.0)
                } else {
                    len_cmp
                }
            });

            for (ek, ev) in entries {
                out.extend_from_slice(&ek);
                out.extend_from_slice(&ev);
            }
        }
        CborValue::Bool(false) => {
            out.push(0b111_00000 | 20);
        }
        CborValue::Bool(true) => {
            out.push(0b111_00000 | 21);
        }
        CborValue::Null => {
            out.push(0b111_00000 | 22);
        }
    }
}

fn encode_type_and_val(major: u8, val: u64, out: &mut Vec<u8>) {
    let mt = major << 5;
    if val < 24 {
        out.push(mt | (val as u8));
    } else if val <= u8::MAX as u64 {
        out.push(mt | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(mt | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(mt | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(mt | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

pub struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
    remaining_item_budget: u64,
    remaining_byte_budget: u64,
    current_depth: u32,
    config: DecoderConfig,
}

impl<'a> Decoder<'a> {
    pub fn new(data: &'a [u8], config: DecoderConfig) -> Result<Self, Error> {
        if data.len() as u64 > config.max_total_input_bytes {
            return Err(Error::ResourceLimitExceeded);
        }
        let byte_budget = data.len() as u64;
        Ok(Self {
            data,
            pos: 0,
            remaining_item_budget: config.max_item_budget,
            remaining_byte_budget: byte_budget,
            current_depth: 0,
            config,
        })
    }

    pub fn decode(&mut self) -> Result<CborValue, Error> {
        let val = self.decode_value()?;
        if self.pos != self.data.len() {
            return Err(Error::TrailingBytes);
        }
        Ok(val)
    }

    fn decode_value(&mut self) -> Result<CborValue, Error> {
        if self.pos >= self.data.len() {
            return Err(Error::UnexpectedEof);
        }

        self.remaining_byte_budget = self
            .remaining_byte_budget
            .checked_sub(1)
            .ok_or(Error::ResourceLimitExceeded)?;

        let initial = self.data[self.pos];
        self.pos += 1;

        let major = initial >> 5;
        let additional = initial & 0x1f;

        match major {
            0 => {
                let val = self.read_val(additional)?;
                Ok(CborValue::Unsigned(val))
            }
            1 => {
                let val = self.read_val(additional)?;
                if val > (i64::MAX as u64) {
                    return Err(Error::InvalidEncoding);
                }
                Ok(CborValue::Negative(-1 - (val as i64)))
            }
            2 => {
                let len = self.read_val(additional)?;
                self.check_string_length(len)?;
                self.check_byte_budget(len)?;
                let bytes = self.read_bytes(len as usize)?;
                Ok(CborValue::Bytes(bytes.to_vec()))
            }
            3 => {
                let len = self.read_val(additional)?;
                self.check_string_length(len)?;
                self.check_byte_budget(len)?;
                let bytes = self.read_bytes(len as usize)?;
                let s = String::from_utf8(bytes.to_vec()).map_err(|_| Error::InvalidEncoding)?;
                Ok(CborValue::Text(s))
            }
            4 => {
                let len = self.read_val(additional)?;
                self.check_collection_length(len)?;
                self.consume_item_budget(len)?;

                self.current_depth += 1;
                if self.current_depth > self.config.max_nesting_depth {
                    return Err(Error::ResourceLimitExceeded);
                }

                let mut arr = Vec::with_capacity(len as usize);
                for _ in 0..len {
                    arr.push(self.decode_value()?);
                }

                self.current_depth -= 1;
                Ok(CborValue::Array(arr))
            }
            5 => {
                let len = self.read_val(additional)?;
                self.check_collection_length(len)?;
                self.consume_item_budget(len.checked_mul(2).ok_or(Error::ResourceLimitExceeded)?)?;

                self.current_depth += 1;
                if self.current_depth > self.config.max_nesting_depth {
                    return Err(Error::ResourceLimitExceeded);
                }

                let mut map = BTreeMap::new();
                let mut last_key_encoded: Option<Vec<u8>> = None;

                for _ in 0..len {
                    let key_start = self.pos;
                    let k = self.decode_value()?;
                    let key_end = self.pos;
                    let key_bytes = self.data[key_start..key_end].to_vec();

                    if let Some(ref last) = last_key_encoded {
                        let len_cmp = last.len().cmp(&key_bytes.len());
                        let cmp = if len_cmp == std::cmp::Ordering::Equal {
                            last.cmp(&key_bytes)
                        } else {
                            len_cmp
                        };

                        match cmp {
                            std::cmp::Ordering::Greater => return Err(Error::NonCanonicalMapOrder),
                            std::cmp::Ordering::Equal => return Err(Error::DuplicateKey),
                            _ => {}
                        }
                    }

                    last_key_encoded = Some(key_bytes.clone()); // store canonical bytes directly for comparison next iteration

                    let v = self.decode_value()?;
                    map.insert(k, v);
                }

                self.current_depth -= 1;
                Ok(CborValue::Map(map))
            }
            6 => Err(Error::ForbiddenType),
            7 => match additional {
                20 => Ok(CborValue::Bool(false)),
                21 => Ok(CborValue::Bool(true)),
                22 => Ok(CborValue::Null),
                25 | 26 | 27 => Err(Error::ForbiddenType),
                31 => Err(Error::InvalidEncoding),
                _ => Err(Error::ForbiddenType),
            },
            _ => Err(Error::InvalidEncoding),
        }
    }

    fn read_val(&mut self, additional: u8) -> Result<u64, Error> {
        match additional {
            0..=23 => Ok(additional as u64),
            24 => {
                let b = self.read_bytes(1)?;
                let v = b[0] as u64;
                if v < 24 {
                    return Err(Error::NotShortestEncoding);
                }
                Ok(v)
            }
            25 => {
                let b = self.read_bytes(2)?;
                let v = u16::from_be_bytes([b[0], b[1]]) as u64;
                if v <= u8::MAX as u64 {
                    return Err(Error::NotShortestEncoding);
                }
                Ok(v)
            }
            26 => {
                let b = self.read_bytes(4)?;
                let v = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64;
                if v <= u16::MAX as u64 {
                    return Err(Error::NotShortestEncoding);
                }
                Ok(v)
            }
            27 => {
                let b = self.read_bytes(8)?;
                let mut arr = [0; 8];
                arr.copy_from_slice(b);
                let v = u64::from_be_bytes(arr);
                if v <= u32::MAX as u64 {
                    return Err(Error::NotShortestEncoding);
                }
                Ok(v)
            }
            31 => Err(Error::InvalidEncoding),
            _ => Err(Error::InvalidEncoding),
        }
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], Error> {
        if self.pos + len > self.data.len() {
            return Err(Error::UnexpectedEof);
        }
        let b = &self.data[self.pos..self.pos + len];
        self.pos += len;
        self.remaining_byte_budget = self
            .remaining_byte_budget
            .checked_sub(len as u64)
            .ok_or(Error::ResourceLimitExceeded)?;
        Ok(b)
    }

    fn check_string_length(&self, len: u64) -> Result<(), Error> {
        if len > self.config.max_bytes_per_string {
            return Err(Error::ResourceLimitExceeded);
        }
        Ok(())
    }

    fn check_byte_budget(&self, len: u64) -> Result<(), Error> {
        if len > self.remaining_byte_budget {
            return Err(Error::ResourceLimitExceeded);
        }
        Ok(())
    }

    fn check_collection_length(&self, len: u64) -> Result<(), Error> {
        if len > self.config.max_collection_members {
            return Err(Error::ResourceLimitExceeded);
        }
        Ok(())
    }

    fn consume_item_budget(&mut self, len: u64) -> Result<(), Error> {
        // Ensure budget is deducted based on declared length for collections upfront
        if len > self.remaining_item_budget {
            return Err(Error::ResourceLimitExceeded);
        }
        self.remaining_item_budget -= len;
        Ok(())
    }
}

pub fn decode(data: &[u8]) -> Result<CborValue, Error> {
    let mut decoder = Decoder::new(data, DecoderConfig::default())?;
    decoder.decode()
}

pub fn canonicalize(value: &CborValue) -> Vec<u8> {
    encode(value)
}
