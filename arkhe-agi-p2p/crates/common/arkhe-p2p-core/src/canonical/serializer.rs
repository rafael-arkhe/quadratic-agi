use std::collections::BTreeMap;

use serde::ser::{
    self, Serialize, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant,
    SerializeTuple, SerializeTupleStruct, SerializeTupleVariant,
};

use super::{encode, CborValue, Error};

/// Serializes any `serde::Serialize` value directly into an `AKG-CBOR-v1` `CborValue`
/// without going through `serde_json` or any third-party CBOR library.
pub fn to_cbor_value<T: Serialize + ?Sized>(value: &T) -> Result<CborValue, Error> {
    value.serialize(CborSerializer)
}

/// Serializes any `serde::Serialize` value directly into canonical `AKG-CBOR-v1` bytes.
pub fn to_vec<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, Error> {
    let val = to_cbor_value(value)?;
    encode(&val)
}

struct CborSerializer;

impl ser::Serializer for CborSerializer {
    type Ok = CborValue;
    type Error = Error;

    type SerializeSeq = SeqSerializer;
    type SerializeTuple = SeqSerializer;
    type SerializeTupleStruct = SeqSerializer;
    type SerializeTupleVariant = TupleVariantSerializer;
    type SerializeMap = MapSerializer;
    type SerializeStruct = StructSerializer;
    type SerializeStructVariant = StructVariantSerializer;

    fn serialize_bool(self, v: bool) -> Result<CborValue, Error> {
        Ok(CborValue::Bool(v))
    }

    fn serialize_i8(self, v: i8) -> Result<CborValue, Error> {
        self.serialize_i64(i64::from(v))
    }

    fn serialize_i16(self, v: i16) -> Result<CborValue, Error> {
        self.serialize_i64(i64::from(v))
    }

    fn serialize_i32(self, v: i32) -> Result<CborValue, Error> {
        self.serialize_i64(i64::from(v))
    }

    fn serialize_i64(self, v: i64) -> Result<CborValue, Error> {
        if v >= 0 {
            Ok(CborValue::Unsigned(v as u64))
        } else {
            Ok(CborValue::Negative(v))
        }
    }

    fn serialize_i128(self, v: i128) -> Result<CborValue, Error> {
        if v >= 0 {
            u64::try_from(v)
                .map(CborValue::Unsigned)
                .map_err(|_| Error::InvalidEncoding)
        } else {
            i64::try_from(v)
                .map(CborValue::Negative)
                .map_err(|_| Error::InvalidEncoding)
        }
    }

    fn serialize_u8(self, v: u8) -> Result<CborValue, Error> {
        Ok(CborValue::Unsigned(u64::from(v)))
    }

    fn serialize_u16(self, v: u16) -> Result<CborValue, Error> {
        Ok(CborValue::Unsigned(u64::from(v)))
    }

    fn serialize_u32(self, v: u32) -> Result<CborValue, Error> {
        Ok(CborValue::Unsigned(u64::from(v)))
    }

    fn serialize_u64(self, v: u64) -> Result<CborValue, Error> {
        Ok(CborValue::Unsigned(v))
    }

    fn serialize_u128(self, v: u128) -> Result<CborValue, Error> {
        u64::try_from(v)
            .map(CborValue::Unsigned)
            .map_err(|_| Error::InvalidEncoding)
    }

    fn serialize_f32(self, _v: f32) -> Result<CborValue, Error> {
        Err(Error::ForbiddenType)
    }

    fn serialize_f64(self, _v: f64) -> Result<CborValue, Error> {
        Err(Error::ForbiddenType)
    }

    fn serialize_char(self, v: char) -> Result<CborValue, Error> {
        Ok(CborValue::Text(v.to_string()))
    }

    fn serialize_str(self, v: &str) -> Result<CborValue, Error> {
        Ok(CborValue::Text(v.to_owned()))
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<CborValue, Error> {
        Ok(CborValue::Bytes(v.to_vec()))
    }

    fn serialize_none(self) -> Result<CborValue, Error> {
        Ok(CborValue::Null)
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<CborValue, Error> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<CborValue, Error> {
        Ok(CborValue::Null)
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<CborValue, Error> {
        Ok(CborValue::Null)
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<CborValue, Error> {
        Ok(CborValue::Text(variant.to_owned()))
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<CborValue, Error> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<CborValue, Error> {
        let mut map = BTreeMap::new();
        map.insert(CborValue::Text(variant.to_owned()), value.serialize(self)?);
        Ok(CborValue::Map(map))
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, Error> {
        Ok(SeqSerializer {
            items: Vec::with_capacity(len.unwrap_or(0)),
        })
    }

    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Error> {
        Ok(SeqSerializer {
            items: Vec::with_capacity(len),
        })
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleStruct, Error> {
        Ok(SeqSerializer {
            items: Vec::with_capacity(len),
        })
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleVariant, Error> {
        Ok(TupleVariantSerializer {
            variant,
            items: Vec::with_capacity(len),
        })
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, Error> {
        Ok(MapSerializer {
            map: BTreeMap::new(),
            next_key: None,
        })
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, Error> {
        Ok(StructSerializer {
            map: BTreeMap::new(),
        })
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Error> {
        Ok(StructVariantSerializer {
            variant,
            map: BTreeMap::new(),
        })
    }
}

struct SeqSerializer {
    items: Vec<CborValue>,
}

impl SerializeSeq for SeqSerializer {
    type Ok = CborValue;
    type Error = Error;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Error> {
        self.items.push(value.serialize(CborSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<CborValue, Error> {
        Ok(CborValue::Array(self.items))
    }
}

impl SerializeTuple for SeqSerializer {
    type Ok = CborValue;
    type Error = Error;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Error> {
        self.items.push(value.serialize(CborSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<CborValue, Error> {
        Ok(CborValue::Array(self.items))
    }
}

impl SerializeTupleStruct for SeqSerializer {
    type Ok = CborValue;
    type Error = Error;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Error> {
        self.items.push(value.serialize(CborSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<CborValue, Error> {
        Ok(CborValue::Array(self.items))
    }
}

struct TupleVariantSerializer {
    variant: &'static str,
    items: Vec<CborValue>,
}

impl SerializeTupleVariant for TupleVariantSerializer {
    type Ok = CborValue;
    type Error = Error;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Error> {
        self.items.push(value.serialize(CborSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<CborValue, Error> {
        let mut map = BTreeMap::new();
        map.insert(
            CborValue::Text(self.variant.to_owned()),
            CborValue::Array(self.items),
        );
        Ok(CborValue::Map(map))
    }
}

struct MapSerializer {
    map: BTreeMap<CborValue, CborValue>,
    next_key: Option<CborValue>,
}

impl SerializeMap for MapSerializer {
    type Ok = CborValue;
    type Error = Error;

    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), Error> {
        self.next_key = Some(key.serialize(CborSerializer)?);
        Ok(())
    }

    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Error> {
        let key = self.next_key.take().ok_or(Error::InvalidEncoding)?;
        let val = value.serialize(CborSerializer)?;
        if self.map.insert(key, val).is_some() {
            return Err(Error::DuplicateKey);
        }
        Ok(())
    }

    fn end(self) -> Result<CborValue, Error> {
        Ok(CborValue::Map(self.map))
    }
}

struct StructSerializer {
    map: BTreeMap<CborValue, CborValue>,
}

impl SerializeStruct for StructSerializer {
    type Ok = CborValue;
    type Error = Error;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        let val = value.serialize(CborSerializer)?;
        if self
            .map
            .insert(CborValue::Text(key.to_owned()), val)
            .is_some()
        {
            return Err(Error::DuplicateKey);
        }
        Ok(())
    }

    fn end(self) -> Result<CborValue, Error> {
        Ok(CborValue::Map(self.map))
    }
}

struct StructVariantSerializer {
    variant: &'static str,
    map: BTreeMap<CborValue, CborValue>,
}

impl SerializeStructVariant for StructVariantSerializer {
    type Ok = CborValue;
    type Error = Error;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        let val = value.serialize(CborSerializer)?;
        if self
            .map
            .insert(CborValue::Text(key.to_owned()), val)
            .is_some()
        {
            return Err(Error::DuplicateKey);
        }
        Ok(())
    }

    fn end(self) -> Result<CborValue, Error> {
        let mut outer = BTreeMap::new();
        outer.insert(
            CborValue::Text(self.variant.to_owned()),
            CborValue::Map(self.map),
        );
        Ok(CborValue::Map(outer))
    }
}
