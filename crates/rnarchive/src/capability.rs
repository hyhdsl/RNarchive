// SPDX-License-Identifier: GPL-3.0-or-later

//! Capability advertising for archive backends.

/// Optional operations an archive backend may support.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Capability {
    /// Create a new archive.
    Create,
    /// Extract entries into a destination.
    Extract,
    /// List entries without writing them.
    List,
    /// Report archive-level information.
    Info,
    /// Verify archive integrity without committing output files.
    Test,
}

impl Capability {
    const fn bit(self) -> u8 {
        match self {
            Self::Create => 1 << 0,
            Self::Extract => 1 << 1,
            Self::List => 1 << 2,
            Self::Info => 1 << 3,
            Self::Test => 1 << 4,
        }
    }
}

/// A compact set of capabilities supported by a backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CapabilitySet(u8);

impl CapabilitySet {
    /// The empty capability set.
    pub const EMPTY: Self = Self(0);
    /// Every capability known to v0.1.0.
    pub const ALL: Self = Self(0b1_1111);

    /// Returns the empty capability set.
    pub const fn empty() -> Self {
        Self::EMPTY
    }

    /// Returns the set containing every known capability.
    pub const fn all() -> Self {
        Self::ALL
    }

    /// Returns a new set with `capability` added.
    pub const fn with(self, capability: Capability) -> Self {
        Self(self.0 | capability.bit())
    }

    /// Returns whether `capability` is present.
    pub const fn supports(self, capability: Capability) -> bool {
        self.0 & capability.bit() != 0
    }

    /// Returns the union of two capability sets.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{Capability, CapabilitySet};

    #[test]
    fn read_only_backends_can_advertise_a_subset() {
        let read_only = CapabilitySet::empty()
            .with(Capability::Extract)
            .with(Capability::List)
            .with(Capability::Info)
            .with(Capability::Test);
        assert!(!read_only.supports(Capability::Create));
        assert!(read_only.supports(Capability::Extract));
    }

    #[test]
    fn all_contains_every_capability_and_union_is_additive() {
        for capability in [
            Capability::Create,
            Capability::Extract,
            Capability::List,
            Capability::Info,
            Capability::Test,
        ] {
            assert!(CapabilitySet::all().supports(capability));
        }
        let combined = CapabilitySet::empty()
            .with(Capability::Create)
            .union(CapabilitySet::empty().with(Capability::Test));
        assert!(combined.supports(Capability::Create));
        assert!(combined.supports(Capability::Test));
        assert_eq!(CapabilitySet::EMPTY, CapabilitySet::empty());
    }
}
