//! The descriptions of the extension types of the records the app sends (`spec/fields.md`,
//! section 12.2): found by the fingerprint in each extension's `data`, among the app's
//! readers and the descriptions its store keeps.

use std::cell::RefCell;
use std::collections::BTreeSet;

use super::{AxtNode, OutgoingRecord, Store, read_json};
use crate::error::Error;
use crate::type_description::TypeDescription;
use crate::value::{Value, hex};

impl<S: Store> AxtNode<S> {
    /// The descriptions the app knows of the extension types in `shared`, once each by
    /// fingerprint, in the order the extensions come: those of the records that go with
    /// their extensions, that is [`OutgoingRecord::with_links`] or every record when
    /// `own_user` says the receiver is an app of the app's own user. An extension whose
    /// description the app does not know, or whose description is of another full name
    /// than the extension's `name`, has none.
    ///
    /// # Errors
    ///
    /// [`Error::Store`] when the store fails.
    pub(crate) fn extension_descriptions(
        &self,
        shared: &[OutgoingRecord<'_>],
        own_user: bool,
    ) -> Result<Vec<TypeDescription>, Error> {
        let mut found: Vec<TypeDescription> = Vec::new();
        for record in shared {
            let Some((type_description, value)) = &record.record else {
                continue;
            };
            if !(record.with_links || own_user) {
                // The record goes without its extensions.
                continue;
            }
            for (name, print) in extensions_of(type_description, value) {
                if found.iter().any(|d| d.fingerprint().0 == print) {
                    continue;
                }
                if let Some(d) = self.description_by_print(&print)?
                    && d.name() == name
                {
                    found.push(d);
                }
            }
        }
        Ok(found)
    }

    /// The description of the fingerprint `print`: of the app's readers, or else the one
    /// its store keeps.
    fn description_by_print(&self, print: &[u8; 8]) -> Result<Option<TypeDescription>, Error> {
        if let Some(reader) = self.readers.values().find(|r| r.fingerprint().0 == *print) {
            return Ok(Some(reader.clone()));
        }
        let kept = read_json(&self.store, &format!("description/{}", hex(print)))?;
        Ok(kept.and_then(|json| TypeDescription::from_json(&json).ok()))
    }
}

/// The `name` and the fingerprint in `data` of every extension of `value`, a record of
/// `type_description`, also nested in objects, lists and maps; none of a value that is
/// no datum of its type, or of an extension whose `data` holds no fingerprint.
fn extensions_of(type_description: &TypeDescription, value: &Value) -> Vec<(String, [u8; 8])> {
    let found = RefCell::new(Vec::new());
    let collect = |items: &str, list: &[Value]| {
        if items == "axt.Extension" {
            found
                .borrow_mut()
                .extend(list.iter().filter_map(extension_print));
        }
        None
    };
    // A value that is no datum fails where it is encoded, not here.
    let _ = type_description.schema().map_record_lists(value, &collect);
    found.into_inner()
}

/// The `name` of `extension`, an `axt.Extension`, and the fingerprint in its `data`.
pub(crate) fn extension_print(extension: &Value) -> Option<(String, [u8; 8])> {
    let (Some(Value::String(name)), Some(Value::Bytes(data))) =
        (extension.field("name"), extension.field("data"))
    else {
        return None;
    };
    let print = data
        .strip_prefix(&[0xc3, 0x01])?
        .get(..8)?
        .try_into()
        .ok()?;
    Some((name.clone(), print))
}

/// The descriptions of `types` and then of `extensions`, once each by fingerprint.
pub(super) fn with_extensions<'a>(
    types: &[&'a TypeDescription],
    extensions: &'a [TypeDescription],
) -> Vec<&'a TypeDescription> {
    let mut seen = BTreeSet::new();
    types
        .iter()
        .copied()
        .chain(extensions)
        .filter(|d| seen.insert(d.fingerprint().0))
        .collect()
}
