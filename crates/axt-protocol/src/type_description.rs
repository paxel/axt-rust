//! A type as an app gives it: its description, with the schema derived from it (AXT
//! `spec/fields.md`, sections 9 and 10).

use serde_json::Value as Json;

use crate::bricks::{self, Field, Kind};
use crate::error::{Error, ErrorCode};
use crate::schema::{Fingerprint, Schema};
use crate::value::Value;

/// A valid description of a type and the schema derived from it.
#[derive(Debug, Clone)]
pub struct TypeDescription {
    datum: Value,
    root: Field,
    schema_text: String,
    schema: Schema,
}

impl TypeDescription {
    /// The description in its JSON form (`spec/fields.md`, section 10.3): the datum of
    /// `axt.Field`, bytes as lower-case hexadecimal and the branch of each union `kind` as
    /// an object of one member named by the brick's full name.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DescriptionInvalid`] for JSON that is not a description in that form,
    /// or a description that is not valid; for a rule of the description its `field`
    /// names the member that breaks it, such as `kind.fields[1].kind.symbols`.
    pub fn from_json(json: &Json) -> Result<Self, Error> {
        Self::from_datum(bricks::description_from_json(json)?)
    }

    /// The description of `text`, its JSON form as text, as [`TypeDescription::from_json`]
    /// reads it.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DescriptionInvalid`] for text that is not JSON, and as
    /// [`TypeDescription::from_json`].
    pub fn from_json_text(text: &str) -> Result<Self, Error> {
        let json: Json = serde_json::from_str(text)
            .map_err(|e| Error::axt(ErrorCode::DescriptionInvalid, e.to_string()))?;
        Self::from_json(&json)
    }

    /// The description of `datum`, a decoded datum of `axt.Field`.
    pub(crate) fn from_datum(datum: Value) -> Result<Self, Error> {
        let root = Field::from_value(&datum)?;
        let schema_text = bricks::derive_schema(&root, &datum)?;
        let schema = Schema::parse(&schema_text)
            .map_err(|e| Error::axt(ErrorCode::DescriptionInvalid, e.to_string()))?;
        Ok(Self {
            datum,
            root,
            schema_text,
            schema,
        })
    }

    /// The description, a decoded datum of `axt.Field`.
    #[must_use]
    pub fn datum(&self) -> &Value {
        &self.datum
    }

    /// The typed field at the root of the description.
    #[cfg(feature = "conformance")]
    pub(crate) fn root(&self) -> &Field {
        &self.root
    }

    /// The text of the derived schema (`spec/fields.md`, section 9.3).
    #[must_use]
    pub fn schema_text(&self) -> &str {
        &self.schema_text
    }

    /// The derived schema.
    #[must_use]
    pub fn schema(&self) -> &Schema {
        &self.schema
    }

    /// The type's full name, such as `com.example.Vet`.
    #[must_use]
    pub fn name(&self) -> &str {
        match &self.root.kind {
            Kind::Object(object) => &object.name,
            // A valid description has an object at its root.
            _ => "",
        }
    }

    /// The fingerprint of the derived schema.
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        self.schema.fingerprint()
    }

    /// The description in its JSON form.
    #[must_use]
    pub fn to_json(&self) -> Json {
        self.datum.to_json()
    }

    /// The Avro binary encoding of `value` as one datum of the derived schema, without a
    /// single-object header; [`TypeDescription::decode`] reads it back.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ValueInvalid`] for a value that is no datum of the type.
    pub fn encode(&self, value: &Value) -> Result<Vec<u8>, Error> {
        self.schema
            .encode_datum(value)
            .map_err(|e| Error::axt(ErrorCode::ValueInvalid, e))
    }

    /// Decodes `bytes`, one datum of the derived schema in the Avro binary encoding that
    /// fills them exactly, as [`TypeDescription::encode`] writes it.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::Undecodable`] for bytes that are no such datum.
    pub fn decode(&self, bytes: &[u8]) -> Result<Value, Error> {
        self.schema
            .decode_datum(bytes)
            .map_err(|e| Error::axt(ErrorCode::Undecodable, e))
    }

    /// Decodes `bytes` that [`TypeDescription::encode`] of `writer`, another version of
    /// the type, wrote, and reads the value as this type by Avro 1.12 schema resolution,
    /// such as with the default of a field that `writer` lacks.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DoesNotResolve`] when the schema of `writer` does not resolve to this
    /// one, and [`ErrorCode::Undecodable`] for bytes that are no datum of `writer` or a
    /// value that this type cannot hold.
    pub fn decode_from(&self, bytes: &[u8], writer: &TypeDescription) -> Result<Value, Error> {
        let resolution = writer
            .schema
            .resolution(&self.schema)
            .map_err(|e| Error::axt(ErrorCode::DoesNotResolve, e))?;
        writer
            .schema
            .decode_datum_as(&resolution, bytes)
            .map_err(|e| Error::axt(ErrorCode::Undecodable, e))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn json() -> Json {
        json!({
            "name": "root",
            "doc": "A type.",
            "texts": {"label": "Type", "label_translations": {"de": "Typ"}},
            "kind": {"axt.ObjectField": {
                "name": "com.example.T",
                "version": 1,
                "fields": [
                    {"name": "data", "doc": "The data.", "texts": {},
                     "kind": {"axt.BytesField": {"default": "00ff"}}},
                    {"name": "share", "doc": "The share.", "texts": {},
                     "kind": {"axt.DoubleField": {"default": 1}}},
                ],
            }},
        })
    }

    #[test]
    fn a_description_goes_to_its_json_form_and_back() {
        let t = TypeDescription::from_json(&json()).unwrap();
        assert_eq!(t.name(), "com.example.T");
        let again = TypeDescription::from_json(&t.to_json()).unwrap();
        assert_eq!(again.to_json(), t.to_json());
        assert_eq!(again.datum(), t.datum());
        let fields = &t.to_json()["kind"]["axt.ObjectField"]["fields"];
        assert_eq!(
            fields[0]["kind"]["axt.BytesField"]["default"],
            json!("00ff")
        );
        assert_eq!(fields[1]["kind"]["axt.DoubleField"]["default"], json!(1.0));
        assert_eq!(t.fingerprint(), t.schema().fingerprint());
        assert_eq!(
            Schema::parse(t.schema_text()).unwrap().canonical_form(),
            t.schema().canonical_form()
        );
    }

    #[test]
    fn a_description_is_read_from_its_text() {
        let t = TypeDescription::from_json_text(&json().to_string()).unwrap();
        assert_eq!(t.name(), "com.example.T");
        let e = TypeDescription::from_json_text("{").unwrap_err();
        assert_eq!(e.code(), Some(ErrorCode::DescriptionInvalid));
    }

    /// com.example.Memo of `version`, with a text and the further `fields`.
    fn memo(version: i64, fields: Vec<Json>) -> TypeDescription {
        let mut all = vec![json!({"name": "text", "doc": "The text.", "texts": {},
            "required": true, "kind": {"axt.StringField": {}}})];
        all.extend(fields);
        TypeDescription::from_json(&json!({
            "name": "memo", "doc": "A memo.", "texts": {},
            "kind": {"axt.ObjectField": {"name": "com.example.Memo", "version": version,
                "fields": all}},
        }))
        .unwrap()
    }

    fn memo_value(fields: Vec<(&str, Value)>) -> Value {
        Value::Record(fields.into_iter().map(|(n, v)| (n.to_owned(), v)).collect())
    }

    #[test]
    fn a_value_goes_to_its_bytes_and_back() {
        let t = TypeDescription::from_json(&json()).unwrap();
        let value = memo_value(vec![
            ("data", Value::Bytes(vec![0, 1, 255])),
            ("share", Value::Double(0.5)),
        ]);
        let bytes = t.encode(&value).unwrap();
        assert_eq!(t.decode(&bytes).unwrap(), value);
        assert_eq!(t.decode_from(&bytes, &t).unwrap(), value);
    }

    #[test]
    fn bytes_of_an_older_version_decode_with_the_default_of_a_new_field() {
        let old = memo(1, vec![]);
        let new = memo(
            2,
            vec![json!({"name": "note", "doc": "The note.", "texts": {},
                "kind": {"axt.StringField": {"default": "none"}}})],
        );
        let bytes = old
            .encode(&memo_value(vec![("text", Value::String("vet".into()))]))
            .unwrap();
        let value = new.decode_from(&bytes, &old).unwrap();
        let Value::Record(fields) = value else {
            panic!("{value:?}");
        };
        assert_eq!(
            fields,
            [
                ("text".to_owned(), Value::String("vet".into())),
                ("note".to_owned(), Value::String("none".into())),
            ]
        );
    }

    #[test]
    fn bytes_that_are_no_datum_and_a_value_that_is_none_fail() {
        let t = TypeDescription::from_json(&json()).unwrap();
        for garbage in [&[][..], &[0xff; 3], &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]] {
            let e = t.decode(garbage).unwrap_err();
            assert_eq!(e.code(), Some(ErrorCode::Undecodable), "{garbage:?}");
            let e = t.decode_from(garbage, &t).unwrap_err();
            assert_eq!(e.code(), Some(ErrorCode::Undecodable), "{garbage:?}");
        }
        let e = t.encode(&Value::Int(1)).unwrap_err();
        assert_eq!(e.code(), Some(ErrorCode::ValueInvalid));
        let other = memo(1, vec![]);
        let e = t.decode_from(&[0], &other).unwrap_err();
        assert_eq!(e.code(), Some(ErrorCode::DoesNotResolve));
    }

    #[test]
    fn json_that_is_not_the_form_is_not_a_valid_description() {
        let with = |name: &str, value: Json| {
            let mut j = json();
            j[name] = value;
            j
        };
        let mut no_doc = json();
        no_doc.as_object_mut().unwrap().remove("doc");
        let mut bad_hex = json();
        bad_hex["kind"]["axt.ObjectField"]["fields"][0]["kind"] =
            json!({"axt.BytesField": {"default": "FF"}});
        for bad in [
            json!("x"),
            no_doc,
            with("kind", json!({"axt.Nope": {}})),
            with(
                "kind",
                json!({"axt.ObjectField": {}, "axt.StringField": {}}),
            ),
            with("doc", json!(1)),
            with("order", json!("x")),
            bad_hex,
        ] {
            let e = TypeDescription::from_json(&bad).unwrap_err();
            assert_eq!(e.code(), Some(ErrorCode::DescriptionInvalid), "{bad}");
        }
        match TypeDescription::from_json(&with("doc", json!(""))).unwrap_err() {
            Error::Axt { field, .. } => assert_eq!(field.as_deref(), Some("doc")),
            other => panic!("{other}"),
        }
    }
}
