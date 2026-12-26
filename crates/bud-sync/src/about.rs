//! What is known of a file and is not in it: where a photo was taken, what
//! was written under it, whether it has a star.
//!
//! It lies in the circle as a file of the wallet's own, so the photo keeps
//! its bytes.

use bud_circle::circle::{Circle, CircleError, New};
use bud_circle::shelf::Kit;
use bud_core::circle_book::Id;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Its media type.
pub const ABOUT_KIND: &str = "application/vnd.budlum.about";

/// What is known of one file.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct About {
    /// When it was taken, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taken: Option<u64>,
    /// Latitude and longitude, in millionths of a degree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place: Option<(i32, i32)>,
    /// The words under it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub words: String,
    /// Whether it has a star.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub starred: bool,
}

impl About {
    /// Whether it says anything the journal does not.
    #[must_use]
    pub const fn says(&self) -> bool {
        self.place.is_some() || !self.words.is_empty() || self.starred
    }

    /// Everything known in `circle`, under the file's version in hex.
    ///
    /// # Errors
    ///
    /// [`CircleError`].
    pub fn all(
        kit: &mut Kit<'_>,
        circle: &mut Circle,
    ) -> Result<BTreeMap<String, Self>, CircleError> {
        let versions: Vec<Id> = circle
            .files()
            .standing()
            .filter(|row| row.version.kind == ABOUT_KIND)
            .map(|row| row.version.version)
            .collect();
        let mut all = BTreeMap::new();
        for version in versions {
            let body = circle.read(kit, &version)?;
            let some: BTreeMap<String, Self> = serde_json::from_slice(&body).unwrap_or_default();
            all.extend(some);
        }
        Ok(all)
    }

    /// Puts what is known into the circle.
    ///
    /// # Errors
    ///
    /// [`CircleError`].
    pub fn keep(
        kit: &mut Kit<'_>,
        circle: &mut Circle,
        known: &BTreeMap<String, Self>,
    ) -> Result<(), CircleError> {
        if known.is_empty() {
            return Ok(());
        }
        let body = serde_json::to_vec(known).map_err(|e| CircleError::State(e.to_string()))?;
        let new = New {
            name: "about".into(),
            kind: ABOUT_KIND.into(),
            time: kit.now,
            over: Vec::new(),
        };
        circle.add(kit, new, body)?;
        Ok(())
    }
}
