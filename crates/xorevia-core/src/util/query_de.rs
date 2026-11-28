//! 手写 `serde::Deserializer`：把 query 串直接反序列化为结构体（零第三方依赖）。
//!
//! 相比 `serde_urlencoded` / `serde_path_to_error`，这里额外支持：
//! - 重复键聚合：同名键的多值会先分组，再按目标类型展开；
//! - `Vec<T>`：`?tag=a&tag=b` 直接得到 `vec!["a", "b"]`；
//! - `Option<T>`：空值（`?limit=`）视为 `None`；
//! - 顶层标量：`Path<u64>` / `Query<u32>` 之类的单值场景；
//! - 缺字段与类型不符都返回可读消息，由提取器翻成 `400`；
//! - 明确拒绝嵌套语法（`a[b]=1` 不支持），保持 query 语义最小且可预测。

use serde::de::value::StrDeserializer;
use serde::de::{
    self, DeserializeSeed, Deserializer, IntoDeserializer, MapAccess, SeqAccess, Visitor,
};
use std::fmt;

/// 反序列化错误：消息原样交给提取器，最终翻成 `400`。
#[derive(Debug, Clone, PartialEq)]
pub struct DeError(pub String);

impl fmt::Display for DeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for DeError {}

impl de::Error for DeError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        DeError(msg.to_string())
    }
}

/// 聚合后的一个键及其全部值。
#[derive(Debug, Clone)]
pub struct Pair<'a> {
    pub key: &'a str,
    pub values: Vec<&'a str>,
}

/// 把扁平 `(key, value)` 序列按键聚合成 `Pair`（保留首次出现顺序）。
pub fn group_pairs<'a, I: IntoIterator<Item = (&'a str, &'a str)>>(pairs: I) -> Vec<Pair<'a>> {
    let mut out: Vec<Pair<'a>> = Vec::new();
    for (k, v) in pairs {
        if let Some(p) = out.iter_mut().find(|p| p.key == k) {
            p.values.push(v);
        } else {
            out.push(Pair {
                key: k,
                values: vec![v],
            });
        }
    }
    out
}

/// 键值对映射的反序列化入口。
pub struct PairsDe<'a> {
    entries: &'a [Pair<'a>],
}

impl<'a> PairsDe<'a> {
    pub fn new(entries: &'a [Pair<'a>]) -> PairsDe<'a> {
        PairsDe { entries }
    }

    fn only(&self) -> Result<&'a [&'a str], DeError> {
        match self.entries {
            [one] => Ok(&one.values),
            [] => Err(DeError("??".into())),
            many => Err(DeError(format!(
                "??? {} {}",
                many.len(),
                many.iter().map(|p| p.key).collect::<Vec<_>>().join(",")
            ))),
        }
    }
}

macro_rules! scalar_from_pairs {
    ($($method:ident, $ty:ty, $visit:ident);* $(;)?) => {
        $(
            fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
                visitor.$visit(parse_scalar::<$ty>(self.only()?)?)
            }
        )*
    };
}

fn parse_scalar<T: std::str::FromStr>(values: &[&str]) -> Result<T, DeError>
where
    T::Err: fmt::Display,
{
    match values.first() {
        Some(s) => s
            .trim()
            .parse::<T>()
            .map_err(|e| DeError(format!("??: {e}"))),
        None => Err(DeError("??".into())),
    }
}

impl<'de, 'a> Deserializer<'de> for PairsDe<'a>
where
    'a: 'de,
{
    type Error = DeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_map(visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_any(visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_map(PairsMap {
            entries: self.entries,
            idx: 0,
        })
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_map(visitor)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_seq(PairsSeq {
            entries: self.entries,
            pair: 0,
            val: 0,
        })
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.entries.is_empty() {
            visitor.visit_none()
        } else {
            visitor.visit_some(ValueDe::new(self.only()?))
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_unit()
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_unit()
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_enum(UnitVariant {
            value: self.only()?[0],
        })
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        <&str as IntoDeserializer<'de, DeError>>::into_deserializer(self.only()?[0])
            .deserialize_any(visitor)
    }

    scalar_from_pairs! {
        deserialize_i8, i8, visit_i8;
        deserialize_i16, i16, visit_i16;
        deserialize_i32, i32, visit_i32;
        deserialize_i64, i64, visit_i64;
        deserialize_i128, i128, visit_i128;
        deserialize_u8, u8, visit_u8;
        deserialize_u16, u16, visit_u16;
        deserialize_u32, u32, visit_u32;
        deserialize_u64, u64, visit_u64;
        deserialize_u128, u128, visit_u128;
        deserialize_f32, f32, visit_f32;
        deserialize_f64, f64, visit_f64;
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let raw = self.only()?[0].trim();
        match raw {
            "true" | "1" | "on" | "yes" => visitor.visit_bool(true),
            "false" | "0" | "off" | "no" => visitor.visit_bool(false),
            other => Err(DeError(format!("??: {other}"))),
        }
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let s = self.only()?[0];
        let mut chars = s.chars();
        match (chars.next(), chars.next()) {
            (Some(c), None) => visitor.visit_char(c),
            _ => Err(DeError(format!("????: {s}"))),
        }
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_borrowed_str(self.only()?[0])
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_borrowed_bytes(self.only()?[0].as_bytes())
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_bytes(visitor)
    }
}

/// 单个键的值视图：兼顾标量与 `Vec<T>` 两种目标形态。
pub struct ValueDe<'a> {
    values: &'a [&'a str],
}

impl<'a> ValueDe<'a> {
    pub fn new(values: &'a [&'a str]) -> ValueDe<'a> {
        ValueDe { values }
    }

    fn first(&self) -> Result<&'a str, DeError> {
        self.values
            .first()
            .copied()
            .ok_or_else(|| DeError("??".into()))
    }
}

macro_rules! scalar_from_value {
    ($($method:ident, $ty:ty, $visit:ident);* $(;)?) => {
        $(
            fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
                visitor.$visit(parse_scalar::<$ty>(&[self.first()?])?)
            }
        )*
    };
}

impl<'de, 'a> Deserializer<'de> for ValueDe<'a>
where
    'a: 'de,
{
    type Error = DeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.values.len() > 1 {
            visitor.visit_seq(ValuesSeq {
                values: self.values,
                idx: 0,
            })
        } else {
            visitor.visit_borrowed_str(self.first()?)
        }
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_any(visitor)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_seq(ValuesSeq {
            values: self.values,
            idx: 0,
        })
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        // 空值视为缺省：`?limit=` => None
        match self.first() {
            Ok(s) if s.trim().is_empty() => visitor.visit_none(),
            Ok(_) => visitor.visit_some(self),
            Err(_) => visitor.visit_none(),
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_unit()
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_unit()
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_enum(UnitVariant {
            value: self.first()?,
        })
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_str(visitor)
    }

    scalar_from_value! {
        deserialize_i8, i8, visit_i8;
        deserialize_i16, i16, visit_i16;
        deserialize_i32, i32, visit_i32;
        deserialize_i64, i64, visit_i64;
        deserialize_i128, i128, visit_i128;
        deserialize_u8, u8, visit_u8;
        deserialize_u16, u16, visit_u16;
        deserialize_u32, u32, visit_u32;
        deserialize_u64, u64, visit_u64;
        deserialize_u128, u128, visit_u128;
        deserialize_f32, f32, visit_f32;
        deserialize_f64, f64, visit_f64;
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.first()?.trim() {
            "true" | "1" | "on" | "yes" => visitor.visit_bool(true),
            "false" | "0" | "off" | "no" => visitor.visit_bool(false),
            other => Err(DeError(format!("??: {other}"))),
        }
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let s = self.first()?;
        let mut it = s.chars();
        match (it.next(), it.next()) {
            (Some(c), None) => visitor.visit_char(c),
            _ => Err(DeError(format!("????: {s}"))),
        }
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_borrowed_str(self.first()?)
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_borrowed_bytes(self.first()?.as_bytes())
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Self::Error> {
        Err(DeError("?? map".into()))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(DeError("????".into()))
    }
}

/// map 。`r
struct PairsMap<'a> {
    entries: &'a [Pair<'a>],
    idx: usize,
}

impl<'de, 'a> MapAccess<'de> for PairsMap<'a>
where
    'a: 'de,
{
    type Error = DeError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        match self.entries.get(self.idx) {
            Some(p) => {
                let de: StrDeserializer<'_, DeError> =
                    <&str as IntoDeserializer<'de, DeError>>::into_deserializer(p.key);
                seed.deserialize(de).map(Some)
            }
            None => Ok(None),
        }
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let p = self
            .entries
            .get(self.idx)
            .ok_or_else(|| DeError("???".into()))?;
        self.idx += 1;
        seed.deserialize(ValueDe::new(&p.values))
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.entries.len() - self.idx)
    }
}

/// 同键多值的顺序访问器。
struct ValuesSeq<'a> {
    values: &'a [&'a str],
    idx: usize,
}

/// 跨键跨值的顺序访问器：支撑 `Query<Vec<T>>` 与顶层序列形态。
struct PairsSeq<'a> {
    entries: &'a [Pair<'a>],
    pair: usize,
    val: usize,
}

impl<'de, 'a> SeqAccess<'de> for PairsSeq<'a>
where
    'a: 'de,
{
    type Error = DeError;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        loop {
            let Some(p) = self.entries.get(self.pair) else {
                return Ok(None);
            };
            if self.val < p.values.len() {
                let de = ValueDe::new(&p.values[self.val..self.val + 1]);
                self.val += 1;
                return seed.deserialize(de).map(Some);
            }
            self.pair += 1;
            self.val = 0;
        }
    }

    fn size_hint(&self) -> Option<usize> {
        Some(
            self.entries
                .iter()
                .skip(self.pair)
                .map(|p| p.values.len())
                .sum(),
        )
    }
}

impl<'de, 'a> SeqAccess<'de> for ValuesSeq<'a>
where
    'a: 'de,
{
    type Error = DeError;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        match self.values.get(self.idx) {
            Some(v) => {
                self.idx += 1;
                seed.deserialize(ValueDe::new(std::slice::from_ref(v)))
                    .map(Some)
            }
            None => Ok(None),
        }
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.values.len() - self.idx)
    }
}

/// 枚举单元变体取值（无负载的变体名）。
struct UnitVariant<'a> {
    value: &'a str,
}

impl<'de, 'a> de::VariantAccess<'de> for UnitVariant<'a>
where
    'a: 'de,
{
    type Error = DeError;

    fn unit_variant(self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        _seed: T,
    ) -> Result<T::Value, Self::Error> {
        Err(DeError(format!("? {}/??", self.value)))
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        _len: usize,
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(DeError(format!("? {}/??", self.value)))
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        _fields: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(DeError(format!("? {}/??", self.value)))
    }
}

impl<'de, 'a> de::EnumAccess<'de> for UnitVariant<'a>
where
    'a: 'de,
{
    type Error = DeError;
    type Variant = UnitVariant<'a>;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let de: StrDeserializer<'_, DeError> =
            <&str as IntoDeserializer<'de, DeError>>::into_deserializer(self.value);
        let val = seed.deserialize(de)?;
        Ok((val, self))
    }
}

/// 从键值对反序列化为 `T: DeserializeOwned`（顶层入口）。
pub fn from_pairs<'a, T>(entries: &'a [Pair<'a>]) -> Result<T, DeError>
where
    T: serde::de::DeserializeOwned,
{
    T::deserialize(PairsDe::new(entries))
}

/// 从 `(key, value)` 迭代器构造并反序列化。
pub fn from_iter<'a, I, T>(pairs: I) -> Result<T, DeError>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
    T: serde::de::DeserializeOwned,
{
    let grouped = group_pairs(pairs);
    from_pairs(&grouped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use std::collections::HashMap;

    #[derive(Debug, Deserialize, PartialEq)]
    struct Page {
        page: u32,
        #[serde(default)]
        limit: Option<u32>,
        #[serde(default)]
        q: String,
    }

    #[derive(Debug, Deserialize, PartialEq)]
    enum Sort {
        Asc,
        Desc,
    }

    #[derive(Debug, Deserialize)]
    struct WithList {
        id: u64,
        tags: Vec<String>,
        flag: bool,
    }

    #[test]
    fn struct_from_query_pairs() {
        let p = group_pairs([("page", "2"), ("limit", "50"), ("q", "rust")]);
        let v: Page = from_pairs(&p).unwrap();
        assert_eq!(
            v,
            Page {
                page: 2,
                limit: Some(50),
                q: "rust".into()
            }
        );
    }

    #[test]
    fn missing_and_empty_optionals() {
        let p = group_pairs([("page", "1")]);
        let v: Page = from_pairs(&p).unwrap();
        assert_eq!(v.limit, None);
        assert_eq!(v.q, "");

        let p2 = group_pairs([("page", "1"), ("limit", "")]);
        let v2: Page = from_pairs(&p2).unwrap();
        assert_eq!(v2.limit, None, "?????");
    }

    #[test]
    fn invalid_number_is_descriptive_error() {
        let p = group_pairs([("page", "abc")]);
        let e = from_pairs::<Page>(&p).unwrap_err();
        assert!(e.0.contains("??"), "{e}");
    }

    #[test]
    fn repeated_keys_become_vec() {
        let p = group_pairs([("id", "7"), ("tags", "a"), ("tags", "b"), ("flag", "true")]);
        let v: WithList = from_pairs(&p).unwrap();
        assert_eq!(v.id, 7);
        assert_eq!(v.tags, vec!["a", "b"]);
        assert!(v.flag);
    }

    #[test]
    fn bool_tokens() {
        for (raw, want) in [
            ("true", true),
            ("1", true),
            ("on", true),
            ("yes", true),
            ("false", false),
            ("0", false),
            ("off", false),
            ("no", false),
        ] {
            let p = group_pairs([("id", "1"), ("tags", "x"), ("flag", raw)]);
            let v: WithList = from_pairs(&p).unwrap();
            assert_eq!(v.flag, want, "{raw}");
        }
        let p = group_pairs([("id", "1"), ("tags", "x"), ("flag", "maybe")]);
        assert!(from_pairs::<WithList>(&p).is_err());
    }

    #[test]
    fn scalar_top_level_from_single_pair() {
        // Path<u64> / Query<u32> 之类的单值场景
        let p = group_pairs([("id", "42")]);
        assert_eq!(from_pairs::<u64>(&p).unwrap(), 42);
        let p2 = group_pairs([("n", "1.5")]);
        assert_eq!(from_pairs::<f64>(&p2).unwrap(), 1.5);
        let p3 = group_pairs([("a", "1"), ("b", "2")]);
        assert!(from_pairs::<u64>(&p3).is_err(), "?");
    }

    #[test]
    fn tuple_top_level_keeps_order() {
        let p = group_pairs([("0", "x"), ("1", "9")]);
        let (a, b): (String, u8) = from_pairs(&p).unwrap();
        assert_eq!((a, b), ("x".into(), 9));
    }

    #[test]
    fn enum_unit_variant() {
        let p = group_pairs([("sort", "Desc")]);
        assert_eq!(from_pairs::<Sort>(&p).unwrap(), Sort::Desc);
    }

    #[test]
    fn hashmap_of_strings() {
        let p = group_pairs([("k1", "v1"), ("k2", "v2")]);
        let m: HashMap<String, String> = from_pairs(&p).unwrap();
        assert_eq!(m.get("k1").map(|s| s.as_str()), Some("v1"));
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn nested_struct_rejected() {
        #[derive(Debug, Deserialize)]
        struct Outer {
            #[allow(dead_code)]
            inner: Page,
        }
        let p = group_pairs([("inner", "x")]);
        let e = from_pairs::<Outer>(&p).unwrap_err();
        assert!(e.0.contains("?"), "{e}");
    }

    #[test]
    fn grouped_pairs_keep_order() {
        let p = group_pairs([("b", "1"), ("a", "2"), ("b", "3")]);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].key, "b");
        assert_eq!(p[0].values, vec!["1", "3"]);
    }

    #[test]
    fn newtype_wrapping_works() {
        #[derive(Debug, Deserialize, PartialEq)]
        struct Id(u64);
        let p = group_pairs([("id", "5")]);
        assert_eq!(from_pairs::<Id>(&p).unwrap(), Id(5));
    }
}
