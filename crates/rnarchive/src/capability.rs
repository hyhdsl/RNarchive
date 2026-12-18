// SPDX-License-Identifier: GPL-3.0-or-later

//! Capability advertising for archive backends.
//!
//! The current release does not yet expose a dynamic backend registry, but the
//! bitset gives future adapters a small, copyable way to describe which
//! operations they implement. Backends must reject an unsupported operation
//! explicitly (`unsupported-feature`) rather than advertising it and failing
//! midway through a write.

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
    /// Returns the one-bit representation used inside [`CapabilitySet`].
    ///
    /// The bit positions are an internal encoding detail; adding a capability
    /// must also update [`CapabilitySet::ALL`] and its test.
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
///
/// The current representation is a single byte with one bit per [`Capability`].
/// Only the bits defined by [`CapabilitySet::ALL`] are meaningful; operations
/// are monotonic additions and the type is cheap to copy into static backend
/// descriptors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CapabilitySet(u8);

impl CapabilitySet {
    /// The empty capability set.
    pub const EMPTY: Self = Self(0);
    /// Every capability known to v0.1.0.
    pub const ALL: Self = Self(0b1_1111);

    /// Returns the empty capability set (no advertised operations).
    pub const fn empty() -> Self {
        Self::EMPTY
    }

    /// Returns the set containing every known capability.
    ///
    /// This describes the profile's full operation vocabulary, not a promise
    /// that every backend implements all of it.
    pub const fn all() -> Self {
        Self::ALL
    }

    /// Returns a new set with `capability` added (idempotent union).
    pub const fn with(self, capability: Capability) -> Self {
        Self(self.0 | capability.bit())
    }

    /// Returns whether `capability` is present.
    pub const fn supports(self, capability: Capability) -> bool {
        self.0 & capability.bit() != 0
    }

    /// Returns the union of two capability sets without changing either input.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{Capability, CapabilitySet};

    #[test]
    /// A read-only backend can advertise Extract/List/Info/Test without Create.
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
    /// ALL covers every known capability and union is additive/idempotent.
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
