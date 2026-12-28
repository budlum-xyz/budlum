//! A value of any `Deserialize` type, made from a number.
//!
//! The payloads of the chain are several hundred nested types. A test that
//! lists its samples by hand covers the shapes its author thought of. This
//! reads the shape from `serde`: a new field, variant or nested struct is in
//! every test that uses it on the day it is written, and `Values` says which
//! enum variants it has not shown yet.
//!
//! The numbers are small or extreme more often than not, and addresses, ids
//! and hashes come from a short list, so two values often name the same
//! account or object. That is what gets a transaction past its first check.

use std::collections::{BTreeMap, BTreeSet};

use serde::de::{
    self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, IntoDeserializer, MapAccess,
    SeqAccess, VariantAccess, Visitor,
};

/// How often one draw is made again after its type refused it.
const DRAWS_AGAIN: u64 = 12;
/// How many fresh values are tried before a shape counts as out of reach.
const VALUES_AGAIN: usize = 64;
/// Nesting below this depth is cut off.
const MAX_DEPTH: usize = 40;

/// Why a type refused what it was given.
#[derive(Debug)]
pub struct Refused(String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

impl de::Error for Refused {
    fn custom<T: std::fmt::Display>(message: T) -> Self {
        Self(message.to_string())
    }
}

/// An enum: its name and its variants.
type Shape = (&'static str, &'static [&'static str]);

/// Which enum variants have been shown, and which enums sit inside a variant.
#[derive(Debug, Clone, Default)]
struct Shown {
    seen: BTreeMap<Shape, Vec<bool>>,
    inside: BTreeMap<(Shape, usize), BTreeSet<Shape>>,
}

impl Shown {
    /// Whether every variant of `shape`, and of every enum inside it, was shown.
    fn complete(&self, shape: &Shape, path: &mut Vec<Shape>) -> bool {
        if path.contains(shape) {
            return true;
        }
        let Some(seen) = self.seen.get(shape) else {
            return true;
        };
        if seen.contains(&false) {
            return false;
        }
        path.push(*shape);
        let all = (0..seen.len()).all(|variant| self.variant_complete(shape, variant, path));
        path.pop();
        all
    }

    fn variant_complete(&self, shape: &Shape, variant: usize, path: &mut Vec<Shape>) -> bool {
        self.inside
            .get(&(*shape, variant))
            .is_none_or(|enums| enums.iter().all(|inner| self.complete(inner, path)))
    }

    /// The variant to show next: one never shown, else one that holds an enum
    /// with something left to show, else whichever `random` lands on.
    fn next(&mut self, shape: Shape, random: u64) -> usize {
        let count = shape.1.len();
        let seen = self.seen.entry(shape).or_insert_with(|| vec![false; count]);
        let variant = seen.iter().position(|seen| !seen).or_else(|| {
            let mut path = vec![shape];
            (0..count).find(|variant| !self.variant_complete(&shape, *variant, &mut path))
        });
        let variant = variant.unwrap_or_else(|| below(random, count));
        if let Some(seen) = self.seen.get_mut(&shape).and_then(|s| s.get_mut(variant)) {
            *seen = true;
        }
        variant
    }
}

/// `random` brought below `limit`, 0 for an empty range.
fn below(random: u64, limit: usize) -> usize {
    usize::try_from(random % u64::try_from(limit.max(1)).unwrap()).unwrap()
}

fn mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// A source of values.
pub struct Values {
    seed: u64,
    /// The addresses, ids and hashes most values draw from.
    pool: Vec<[u8; 32]>,
    /// Texts a string may be instead of a hexadecimal id.
    words: &'static [&'static str],
    shown: Shown,
}

impl Values {
    pub fn new(seed: u64, pool: &[[u8; 32]]) -> Self {
        Self {
            seed: mix(seed),
            pool: pool.to_vec(),
            words: &[],
            shown: Shown::default(),
        }
    }

    /// The same source, whose strings are often one of `words`.
    pub fn with_words(mut self, words: &'static [&'static str]) -> Self {
        self.words = words;
        self
    }

    /// The next random number.
    pub fn number(&mut self) -> u64 {
        self.seed = self.seed.wrapping_add(0xd1b5_4a32_d192_ed03);
        mix(self.seed)
    }

    /// The next random number below `limit`.
    pub fn below(&mut self, limit: usize) -> usize {
        below(self.number(), limit)
    }

    /// The next value of `T`.
    ///
    /// # Panics
    ///
    /// When `T` refuses every value drawn for it.
    pub fn make<T: DeserializeOwned>(&mut self) -> T {
        let mut last = String::new();
        for _ in 0..VALUES_AGAIN {
            let seed = self.number();
            let before = self.shown.clone();
            let mut again: Vec<u64> = Vec::new();
            loop {
                let mut pass = Pass {
                    seed,
                    pool: &self.pool,
                    words: self.words,
                    shown: &mut self.shown,
                    again: &mut again,
                    draws: 0,
                    depth: 0,
                    open: Vec::new(),
                    byte: None,
                    byte_element: false,
                };
                match T::deserialize(&mut pass) {
                    Ok(value) => return value,
                    Err(refused) => last = refused.0,
                }
                let draws = pass.draws;
                self.shown = before.clone();
                again.truncate(draws);
                match again.last_mut() {
                    Some(count) if *count < DRAWS_AGAIN => *count += 1,
                    _ => break,
                }
            }
        }
        panic!(
            "no value of {} is accepted, the last refusal is: {last}",
            std::any::type_name::<T>()
        );
    }

    /// Whether every enum met so far was shown in every variant.
    pub fn all_shown(&self) -> bool {
        self.shown.seen.values().all(|seen| !seen.contains(&false))
    }

    /// The enum variants met and not shown.
    pub fn not_shown(&self) -> Vec<String> {
        let mut out = Vec::new();
        for ((name, variants), seen) in &self.shown.seen {
            for (variant, seen) in variants.iter().zip(seen) {
                if !seen {
                    out.push(format!("{name}::{variant}"));
                }
            }
        }
        out
    }
}

/// One pass over one value. A draw its type refuses is made again, with
/// another outcome, in the next pass.
struct Pass<'v> {
    seed: u64,
    pool: &'v [[u8; 32]],
    words: &'static [&'static str],
    shown: &'v mut Shown,
    again: &'v mut Vec<u64>,
    draws: usize,
    depth: usize,
    /// The enum variants around the current position.
    open: Vec<(Shape, usize)>,
    /// The byte the next `u8` is, inside a 32-byte array.
    byte: Option<u8>,
    /// Whether the value just read was a bare `u8`.
    byte_element: bool,
}

impl Pass<'_> {
    /// A random number for this position and how often it was refused.
    fn draw(&mut self) -> (u64, u64) {
        if self.again.len() == self.draws {
            self.again.push(0);
        }
        let again = self.again[self.draws];
        self.draws += 1;
        let position = u64::try_from(self.draws).unwrap();
        (
            mix(self.seed ^ mix(position ^ mix(again).rotate_left(17))),
            again,
        )
    }

    fn number(&mut self) -> u64 {
        self.byte = None;
        self.byte_element = false;
        let (random, _) = self.draw();
        let value = random >> 8;
        match random % 16 {
            0..=5 => value % 4,
            6..=9 => value % 128,
            10..=12 => value % 1_000_000,
            13 => u64::MAX - value % 3,
            _ => mix(value),
        }
    }

    /// A 32-byte value: most often one that other values name too.
    fn known(&mut self) -> [u8; 32] {
        let (random, _) = self.draw();
        let value = random >> 8;
        match random % 8 {
            0 => {
                let mut out = [0u8; 32];
                for (i, chunk) in out.chunks_mut(8).enumerate() {
                    let word = mix(value ^ u64::try_from(i).unwrap());
                    chunk.copy_from_slice(&word.to_le_bytes());
                }
                out
            }
            1 => [u8::try_from(value % 4).unwrap(); 32],
            _ if self.pool.is_empty() => [u8::try_from(value % 8).unwrap(); 32],
            _ => self.pool[below(value, self.pool.len())],
        }
    }

    fn text(&mut self) -> String {
        self.byte = None;
        self.byte_element = false;
        let (random, again) = self.draw();
        // A type that reads an id out of its string refuses a word, and the
        // next pass offers the id.
        if again == 0 && !self.words.is_empty() && random % 2 == 0 {
            return self.words[below(random >> 8, self.words.len())].to_string();
        }
        let form = again.saturating_sub(u64::from(!self.words.is_empty())) % 5;
        let bytes = if self.pool.is_empty() || random % 8 == 0 {
            [u8::try_from(random >> 60).unwrap(); 32]
        } else {
            self.pool[below(random >> 8, self.pool.len())]
        };
        match form {
            0 => hex::encode(bytes),
            1 => hex::encode(bytes).repeat(2),
            2 => format!("0x{}", hex::encode(&bytes[..20])),
            3 => (random % 1_000).to_string(),
            _ => String::new(),
        }
    }

    fn bytes(&mut self) -> Vec<u8> {
        self.byte = None;
        self.byte_element = false;
        let (random, again) = self.draw();
        let lengths = [64usize, 32, 48, 96, 20, 33, 0];
        let length = lengths[usize::try_from(again).unwrap() % lengths.len()];
        vec![u8::try_from(random >> 57).unwrap(); length]
    }

    /// How many elements a list has: more often some than none.
    fn count(&mut self) -> usize {
        let (random, _) = self.draw();
        if self.depth > MAX_DEPTH {
            0
        } else {
            below(random, 4).min(2)
        }
    }

    fn nested<T>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<T, Refused>,
    ) -> Result<T, Refused> {
        self.byte = None;
        self.depth += 1;
        let out = read(self);
        self.depth -= 1;
        self.byte = None;
        self.byte_element = false;
        out
    }
}

/// The elements of a list, a tuple or a struct.
struct Elements<'p, 'v> {
    pass: &'p mut Pass<'v>,
    left: usize,
    at: usize,
    /// A list may turn out to be a byte string, which gets a byte string's
    /// length.
    list: bool,
    pattern: Option<[u8; 32]>,
}

impl<'de> SeqAccess<'de> for Elements<'_, '_> {
    type Error = Refused;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Refused> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left -= 1;
        self.pass.byte = self.pattern.map(|pattern| pattern[self.at % 32]);
        self.pass.byte_element = false;
        let value = seed.deserialize(&mut *self.pass)?;
        let byte = std::mem::take(&mut self.pass.byte_element);
        if self.list && self.at == 0 && byte {
            let (random, _) = self.pass.draw();
            let lengths = [1usize, 3, 20, 32, 33, 48, 64, 96];
            self.left = lengths[below(random, lengths.len())] - 1;
            if self.left == 31 {
                self.pattern = Some(self.pass.known());
            }
        }
        self.at += 1;
        Ok(Some(value))
    }
}

/// The entries of a map.
struct Entries<'p, 'v> {
    pass: &'p mut Pass<'v>,
    left: usize,
}

impl<'de> MapAccess<'de> for Entries<'_, '_> {
    type Error = Refused;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Refused> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left -= 1;
        seed.deserialize(&mut *self.pass).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Refused> {
        seed.deserialize(&mut *self.pass)
    }
}

/// One variant of an enum.
struct Variant<'p, 'v> {
    pass: &'p mut Pass<'v>,
    index: u32,
    /// The name `serde` lists at `index`, when it lists one.
    name: Option<&'static str>,
}

impl<'de> EnumAccess<'de> for Variant<'_, '_> {
    type Error = Refused;
    type Variant = Self;

    /// The variant by its name, as `serde` lists it, else by its index.
    ///
    /// The list holds every alias too: an enum of one variant with one alias
    /// lists two names, and index 1 is out of range. By name, an alias is
    /// accepted as the variant it stands for; by index it never was, so the
    /// enum stayed unfinished and every later value was spent on it.
    fn variant_seed<V: DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self), Refused> {
        let value = match self.name {
            Some(name) => {
                let name: de::value::BorrowedStrDeserializer<'_, Refused> =
                    de::value::BorrowedStrDeserializer::new(name);
                seed.deserialize(name)?
            }
            None => {
                let index: de::value::U32Deserializer<Refused> = self.index.into_deserializer();
                seed.deserialize(index)?
            }
        };
        Ok((value, self))
    }
}

impl<'de> VariantAccess<'de> for Variant<'_, '_> {
    type Error = Refused;

    fn unit_variant(self) -> Result<(), Refused> {
        Ok(())
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, Refused> {
        seed.deserialize(&mut *self.pass)
    }

    fn tuple_variant<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, Refused> {
        self.pass.deserialize_tuple(len, visitor)
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Refused> {
        self.pass.deserialize_tuple(fields.len(), visitor)
    }
}

/// The primitive methods: each gives its visitor one number.
macro_rules! numbers {
    ($($method:ident $visit:ident $type:ty,)*) => {
        $(fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
            let mut bytes = [0u8; size_of::<$type>()];
            let word = self.number().to_le_bytes();
            // A number wider than a word keeps its high half empty.
            for (byte, from) in bytes.iter_mut().zip(word) {
                *byte = from;
            }
            visitor.$visit(<$type>::from_le_bytes(bytes))
        })*
    };
}

impl<'de> Deserializer<'de> for &mut Pass<'_> {
    type Error = Refused;

    numbers! {
        deserialize_u16 visit_u16 u16,
        deserialize_u32 visit_u32 u32,
        deserialize_u64 visit_u64 u64,
        deserialize_u128 visit_u128 u128,
        deserialize_i8 visit_i8 i8,
        deserialize_i16 visit_i16 i16,
        deserialize_i32 visit_i32 i32,
        deserialize_i64 visit_i64 i64,
        deserialize_i128 visit_i128 i128,
    }

    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
        let byte = match self.byte.take() {
            Some(byte) => byte,
            None => self.number().to_le_bytes()[0],
        };
        self.byte_element = true;
        visitor.visit_u8(byte)
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
        let value = self.number() % 2 == 1;
        visitor.visit_bool(value)
    }

    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
        let value = u16::from(self.number().to_le_bytes()[0]);
        visitor.visit_f32(f32::from(value))
    }

    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
        let value = u16::from(self.number().to_le_bytes()[0]);
        visitor.visit_f64(f64::from(value))
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
        let value = b'a' + self.number().to_le_bytes()[0] % 26;
        visitor.visit_char(char::from(value))
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
        let text = self.text();
        visitor.visit_string(text)
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
        self.deserialize_str(visitor)
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
        let bytes = self.bytes();
        visitor.visit_byte_buf(bytes)
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
        let (random, _) = self.draw();
        let some = random % 4 != 0 && self.depth <= MAX_DEPTH;
        self.nested(|pass| {
            if some {
                visitor.visit_some(pass)
            } else {
                visitor.visit_none()
            }
        })
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
        visitor.visit_unit()
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Refused> {
        visitor.visit_unit()
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Refused> {
        self.nested(|pass| visitor.visit_newtype_struct(pass))
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
        let left = self.count();
        self.nested(|pass| {
            visitor.visit_seq(Elements {
                pass,
                left,
                at: 0,
                list: true,
                pattern: None,
            })
        })
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Refused> {
        let pattern = if len == 32 { Some(self.known()) } else { None };
        self.nested(|pass| {
            visitor.visit_seq(Elements {
                pass,
                left: len,
                at: 0,
                list: false,
                pattern,
            })
        })
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Refused> {
        self.deserialize_tuple(len, visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
        let left = self.count();
        self.nested(|pass| visitor.visit_map(Entries { pass, left }))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Refused> {
        self.deserialize_tuple(fields.len(), visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Refused> {
        let shape = (name, variants);
        if let Some(around) = self.open.last() {
            self.shown.inside.entry(*around).or_default().insert(shape);
        }
        let (random, again) = self.draw();
        let variant = self.shown.next(shape, random);
        // A tag its type refuses is tried one further: a type may leave a
        // gap in its tags.
        let index = u64::try_from(variant).unwrap() + again;
        let name = usize::try_from(index)
            .ok()
            .and_then(|at| variants.get(at))
            .copied();
        let index = u32::try_from(index).unwrap();
        self.open.push((shape, variant));
        let out = self.nested(|pass| visitor.visit_enum(Variant { pass, index, name }));
        self.open.pop();
        out
    }

    fn deserialize_any<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Refused> {
        Err(de::Error::custom("the type does not say what it holds"))
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
        self.deserialize_any(visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
        self.deserialize_any(visitor)
    }

    fn is_human_readable(&self) -> bool {
        false
    }
}

#[test]
fn a_value_is_a_function_of_its_seed_and_every_variant_comes_up() {
    #[derive(Debug, PartialEq, serde::Deserialize)]
    enum Inner {
        One,
        Two { list: Vec<u8> },
        Three([u8; 32]),
    }
    #[derive(Debug, PartialEq, serde::Deserialize)]
    enum Outer {
        Empty,
        Holds(Option<Inner>, u128),
        Text(String),
    }

    let make = |seed| {
        let mut values = Values::new(seed, &[[7u8; 32]]);
        let made: Vec<Outer> = (0..40).map(|_| values.make()).collect();
        assert!(values.all_shown(), "{:?}", values.not_shown());
        made
    };
    assert_eq!(make(1), make(1));
    assert_ne!(make(1), make(2));
}
