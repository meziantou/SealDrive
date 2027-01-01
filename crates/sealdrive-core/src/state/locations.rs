//! Where a chunk is stored. Kept small: a large vault has millions of chunks, and nearly all are in a single pack.

use std::collections::{BTreeMap, btree_map};
use std::iter::{Chain, Flatten};
use std::option;

use super::ChunkLocation;
use crate::ids::Id;

/// The locations of a chunk by pack, in the order of the pack IDs. A single location needs no allocation of its own.
#[derive(Clone, Debug)]
pub struct Locations(Repr);

#[derive(Clone, Debug)]
enum Repr {
    One(Id, ChunkLocation),
    /// Never exactly one location. An empty map does not allocate.
    Many(BTreeMap<Id, ChunkLocation>),
}

impl Default for Locations {
    fn default() -> Self {
        Self(Repr::Many(BTreeMap::new()))
    }
}

impl Locations {
    // Not `BTreeMap::is_empty`: clippy wants this function `const` since Rust 1.101, and older versions then can't compile it.
    pub fn is_empty(&self) -> bool {
        matches!(&self.0, Repr::Many(m) if m.first_key_value().is_none())
    }

    pub fn get(&self, pack: &Id) -> Option<&ChunkLocation> {
        match &self.0 {
            Repr::One(p, l) => (p == pack).then_some(l),
            Repr::Many(m) => m.get(pack),
        }
    }

    /// The location in `pack`, added with its default value if there is none.
    pub fn get_or_default(&mut self, pack: Id) -> &mut ChunkLocation {
        match &mut self.0 {
            Repr::One(p, l) if *p != pack => self.0 = Repr::Many(BTreeMap::from([(*p, *l)])),
            Repr::Many(m) if m.is_empty() => self.0 = Repr::One(pack, ChunkLocation::default()),
            _ => {}
        }
        match &mut self.0 {
            Repr::One(_, l) => l,
            Repr::Many(m) => m.entry(pack).or_default(),
        }
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&Id, &ChunkLocation) -> bool) {
        match &mut self.0 {
            Repr::One(p, l) => {
                if !keep(p, l) {
                    *self = Self::default();
                }
            }
            Repr::Many(m) => {
                m.retain(|p, l| keep(p, l));
                if m.len() == 1
                    && let Some((p, l)) = m.pop_first()
                {
                    self.0 = Repr::One(p, l);
                }
            }
        }
    }

    pub fn iter(&self) -> Iter<'_> {
        let (one, many) = match &self.0 {
            Repr::One(p, l) => (Some((p, l)), None),
            Repr::Many(m) => (None, Some(m.iter())),
        };
        one.into_iter().chain(many.into_iter().flatten())
    }
}

type Iter<'a> = Chain<option::IntoIter<(&'a Id, &'a ChunkLocation)>, Flatten<option::IntoIter<btree_map::Iter<'a, Id, ChunkLocation>>>>;

impl<'a> IntoIterator for &'a Locations {
    type Item = (&'a Id, &'a ChunkLocation);
    type IntoIter = Iter<'a>;

    fn into_iter(self) -> Iter<'a> {
        self.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Same content and order as a plain map, through every change between no, one and several locations.
    #[test]
    fn behaves_like_a_map() {
        let id = |b| Id([b; 16]);
        let mut locs = Locations::default();
        let mut map = BTreeMap::<Id, ChunkLocation>::new();
        assert!(locs.is_empty());
        let check = |locs: &Locations, map: &BTreeMap<Id, ChunkLocation>| {
            assert!(locs.iter().eq(map));
            assert_eq!(locs.is_empty(), map.is_empty());
            for b in 0..6 {
                assert_eq!(locs.get(&id(b)), map.get(&id(b)));
            }
            assert_eq!(matches!(locs.0, Repr::One(..)), map.len() == 1);
        };
        // Pack 3 is updated in place, then others are added before and after it.
        for (offset, b) in (1..).zip([3, 3, 5, 1, 3]) {
            locs.get_or_default(id(b)).offset = offset;
            map.entry(id(b)).or_default().offset = offset;
            check(&locs, &map);
        }
        for removed in [4, 5, 1, 2, 3] {
            locs.retain(|p, _| *p != id(removed));
            map.retain(|p, _| *p != id(removed));
            check(&locs, &map);
        }
    }

    #[test]
    fn stays_small() {
        assert!(size_of::<Locations>() <= 72, "{}", size_of::<Locations>());
    }
}
