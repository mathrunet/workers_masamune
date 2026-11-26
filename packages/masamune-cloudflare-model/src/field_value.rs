use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Dynamic JSON object map.
pub type DynamicMap = Map<String, Value>;

/// Dynamic JSON array.
pub type DynamicList = Vec<Value>;

/// Source of a `ModelFieldValue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ModelFieldValueSource {
    #[default]
    User,
    Server,
}

fn default_source() -> ModelFieldValueSource {
    ModelFieldValueSource::User
}

macro_rules! field_type_fn {
    ($fn_name:ident, $tag:literal) => {
        fn $fn_name() -> String {
            $tag.to_string()
        }
    };
}

field_type_fn!(type_server_command, "ModelServerCommandBase");
field_type_fn!(type_counter, "ModelCounter");
field_type_fn!(type_timestamp, "ModelTimestamp");
field_type_fn!(type_date, "ModelDate");
field_type_fn!(type_time, "ModelTime");
field_type_fn!(type_timestamp_range, "ModelTimestampRange");
field_type_fn!(type_date_range, "ModelDateRange");
field_type_fn!(type_time_range, "ModelTimeRange");
field_type_fn!(type_locale, "ModelLocale");
field_type_fn!(type_localized_value, "ModelLocalizedValue");
field_type_fn!(type_uri, "ModelUri");
field_type_fn!(type_image_uri, "ModelImageUri");
field_type_fn!(type_video_uri, "ModelVideoUri");
field_type_fn!(type_search, "ModelSearch");
field_type_fn!(type_token, "ModelToken");
field_type_fn!(type_geo_value, "ModelGeoValue");
field_type_fn!(type_vector_value, "ModelVectorValue");
field_type_fn!(type_ref_base, "ModelRefBase");

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelServerCommandBase {
    #[serde(rename = "@type", default = "type_server_command")]
    pub field_type: String,
    #[serde(rename = "@source", default = "default_source")]
    pub source: ModelFieldValueSource,
    #[serde(rename = "@command")]
    pub command: String,
    #[serde(rename = "@public", default)]
    pub public_parameters: DynamicMap,
    #[serde(rename = "@private", default)]
    pub private_parameters: DynamicMap,
}

impl ModelServerCommandBase {
    pub fn new(
        command: impl Into<String>,
        public_parameters: DynamicMap,
        private_parameters: DynamicMap,
        source: Option<ModelFieldValueSource>,
    ) -> Self {
        Self {
            field_type: type_server_command(),
            source: source.unwrap_or_default(),
            command: command.into(),
            public_parameters,
            private_parameters,
        }
    }

    pub fn value(&self) -> &str {
        &self.command
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelCounter {
    #[serde(rename = "@type", default = "type_counter")]
    pub field_type: String,
    #[serde(rename = "@source", default = "default_source")]
    pub source: ModelFieldValueSource,
    #[serde(rename = "@value")]
    pub base_value: i64,
    #[serde(rename = "@increment", default)]
    pub increment: i64,
}

impl ModelCounter {
    pub fn new(base_value: i64, increment: i64, source: Option<ModelFieldValueSource>) -> Self {
        Self {
            field_type: type_counter(),
            source: source.unwrap_or_default(),
            base_value,
            increment,
        }
    }

    pub fn value(&self) -> i64 {
        self.base_value + self.increment
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelTimestamp {
    #[serde(rename = "@type", default = "type_timestamp")]
    pub field_type: String,
    #[serde(rename = "@source", default = "default_source")]
    pub source: ModelFieldValueSource,
    /// Epoch time in microseconds.
    #[serde(rename = "@time")]
    pub time_micros: i64,
}

impl ModelTimestamp {
    pub fn from_micros(time_micros: i64, source: Option<ModelFieldValueSource>) -> Self {
        Self {
            field_type: type_timestamp(),
            source: source.unwrap_or_default(),
            time_micros,
        }
    }

    pub fn from_millis(time_millis: i64, source: Option<ModelFieldValueSource>) -> Self {
        Self::from_micros(time_millis * 1000, source)
    }

    pub fn millis(&self) -> i64 {
        self.time_micros / 1000
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelDate {
    #[serde(rename = "@type", default = "type_date")]
    pub field_type: String,
    #[serde(rename = "@source", default = "default_source")]
    pub source: ModelFieldValueSource,
    #[serde(rename = "@time")]
    pub time: i64,
}

impl ModelDate {
    pub fn new(time: i64, source: Option<ModelFieldValueSource>) -> Self {
        Self {
            field_type: type_date(),
            source: source.unwrap_or_default(),
            time,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelTime {
    #[serde(rename = "@type", default = "type_time")]
    pub field_type: String,
    #[serde(rename = "@source", default = "default_source")]
    pub source: ModelFieldValueSource,
    #[serde(rename = "@time")]
    pub time: i64,
}

impl ModelTime {
    pub fn new(time: i64, source: Option<ModelFieldValueSource>) -> Self {
        Self {
            field_type: type_time(),
            source: source.unwrap_or_default(),
            time,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelTimestampRange {
    #[serde(rename = "@type", default = "type_timestamp_range")]
    pub field_type: String,
    #[serde(rename = "@source", default = "default_source")]
    pub source: ModelFieldValueSource,
    #[serde(rename = "@start")]
    pub start: i64,
    #[serde(rename = "@end")]
    pub end: i64,
}

impl ModelTimestampRange {
    pub fn new(start: i64, end: i64, source: Option<ModelFieldValueSource>) -> Self {
        let (start, end) = if start <= end { (start, end) } else { (end, start) };
        Self {
            field_type: type_timestamp_range(),
            source: source.unwrap_or_default(),
            start,
            end,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelDateRange {
    #[serde(rename = "@type", default = "type_date_range")]
    pub field_type: String,
    #[serde(rename = "@source", default = "default_source")]
    pub source: ModelFieldValueSource,
    #[serde(rename = "@start")]
    pub start: i64,
    #[serde(rename = "@end")]
    pub end: i64,
}

impl ModelDateRange {
    pub fn new(start: i64, end: i64, source: Option<ModelFieldValueSource>) -> Self {
        let (start, end) = if start <= end { (start, end) } else { (end, start) };
        Self {
            field_type: type_date_range(),
            source: source.unwrap_or_default(),
            start,
            end,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelTimeRange {
    #[serde(rename = "@type", default = "type_time_range")]
    pub field_type: String,
    #[serde(rename = "@source", default = "default_source")]
    pub source: ModelFieldValueSource,
    #[serde(rename = "@start")]
    pub start: i64,
    #[serde(rename = "@end")]
    pub end: i64,
}

impl ModelTimeRange {
    pub fn new(start: i64, end: i64, source: Option<ModelFieldValueSource>) -> Self {
        let (start, end) = if start <= end { (start, end) } else { (end, start) };
        Self {
            field_type: type_time_range(),
            source: source.unwrap_or_default(),
            start,
            end,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelLocale {
    #[serde(rename = "@type", default = "type_locale")]
    pub field_type: String,
    #[serde(rename = "@source", default = "default_source")]
    pub source: ModelFieldValueSource,
    #[serde(rename = "@language")]
    pub language: String,
    #[serde(rename = "@country", skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
}

impl ModelLocale {
    pub fn new(
        language: impl Into<String>,
        country: Option<String>,
        source: Option<ModelFieldValueSource>,
    ) -> Self {
        Self {
            field_type: type_locale(),
            source: source.unwrap_or_default(),
            language: language.into(),
            country,
        }
    }

    pub fn value(&self) -> String {
        match &self.country {
            Some(c) if !c.is_empty() => format!("{}_{}", self.language, c),
            _ => self.language.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelLocalizedLocaleValue {
    pub language: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    pub value: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelLocalizedValue {
    #[serde(rename = "@type", default = "type_localized_value")]
    pub field_type: String,
    #[serde(rename = "@source", default = "default_source")]
    pub source: ModelFieldValueSource,
    #[serde(rename = "@localized", default)]
    pub localized: Vec<ModelLocalizedLocaleValue>,
}

impl ModelLocalizedValue {
    pub fn new(
        localized: Vec<ModelLocalizedLocaleValue>,
        source: Option<ModelFieldValueSource>,
    ) -> Self {
        Self {
            field_type: type_localized_value(),
            source: source.unwrap_or_default(),
            localized,
        }
    }

    pub fn get(&self, locale: &str) -> Option<&ModelLocalizedLocaleValue> {
        self.localized.iter().find(|item| item.language == locale)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelUri {
    #[serde(rename = "@type", default = "type_uri")]
    pub field_type: String,
    #[serde(rename = "@source", default = "default_source")]
    pub source: ModelFieldValueSource,
    #[serde(rename = "@uri")]
    pub uri: String,
}

impl ModelUri {
    pub fn new(uri: impl Into<String>, source: Option<ModelFieldValueSource>) -> Self {
        Self {
            field_type: type_uri(),
            source: source.unwrap_or_default(),
            uri: uri.into(),
        }
    }

    pub fn value(&self) -> &str {
        &self.uri
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelImageUri {
    #[serde(rename = "@type", default = "type_image_uri")]
    pub field_type: String,
    #[serde(rename = "@source", default = "default_source")]
    pub source: ModelFieldValueSource,
    #[serde(rename = "@uri")]
    pub uri: String,
}

impl ModelImageUri {
    pub fn new(uri: impl Into<String>, source: Option<ModelFieldValueSource>) -> Self {
        Self {
            field_type: type_image_uri(),
            source: source.unwrap_or_default(),
            uri: uri.into(),
        }
    }

    pub fn value(&self) -> &str {
        &self.uri
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelVideoUri {
    #[serde(rename = "@type", default = "type_video_uri")]
    pub field_type: String,
    #[serde(rename = "@source", default = "default_source")]
    pub source: ModelFieldValueSource,
    #[serde(rename = "@uri")]
    pub uri: String,
}

impl ModelVideoUri {
    pub fn new(uri: impl Into<String>, source: Option<ModelFieldValueSource>) -> Self {
        Self {
            field_type: type_video_uri(),
            source: source.unwrap_or_default(),
            uri: uri.into(),
        }
    }

    pub fn value(&self) -> &str {
        &self.uri
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelSearch {
    #[serde(rename = "@type", default = "type_search")]
    pub field_type: String,
    #[serde(rename = "@source", default = "default_source")]
    pub source: ModelFieldValueSource,
    #[serde(rename = "@list", default)]
    pub list: Vec<String>,
}

impl ModelSearch {
    pub fn new(list: Vec<String>, source: Option<ModelFieldValueSource>) -> Self {
        Self {
            field_type: type_search(),
            source: source.unwrap_or_default(),
            list,
        }
    }

    pub fn value(&self) -> &[String] {
        &self.list
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelToken {
    #[serde(rename = "@type", default = "type_token")]
    pub field_type: String,
    #[serde(rename = "@source", default = "default_source")]
    pub source: ModelFieldValueSource,
    #[serde(rename = "@list", default)]
    pub list: Vec<String>,
}

impl ModelToken {
    pub fn new(list: Vec<String>, source: Option<ModelFieldValueSource>) -> Self {
        Self {
            field_type: type_token(),
            source: source.unwrap_or_default(),
            list,
        }
    }

    pub fn value(&self) -> &[String] {
        &self.list
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelGeoValue {
    #[serde(rename = "@type", default = "type_geo_value")]
    pub field_type: String,
    #[serde(rename = "@source", default = "default_source")]
    pub source: ModelFieldValueSource,
    #[serde(rename = "@latitude")]
    pub latitude: f64,
    #[serde(rename = "@longitude")]
    pub longitude: f64,
    #[serde(rename = "@radiusKm", skip_serializing_if = "Option::is_none")]
    pub radius_km: Option<f64>,
}

impl ModelGeoValue {
    pub fn new(latitude: f64, longitude: f64, source: Option<ModelFieldValueSource>) -> Self {
        Self {
            field_type: type_geo_value(),
            source: source.unwrap_or_default(),
            latitude,
            longitude,
            radius_km: None,
        }
    }

    pub fn with_radius_km(mut self, radius_km: f64) -> Self {
        self.radius_km = Some(radius_km);
        self
    }

    pub fn geo_hash(&self) -> String {
        let radius = self.radius_km.unwrap_or(1.0);
        let precision = geo_hash_precision(radius);
        geo_hash_encode(self.latitude, self.longitude, precision)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelVectorValue {
    #[serde(rename = "@type", default = "type_vector_value")]
    pub field_type: String,
    #[serde(rename = "@source", default = "default_source")]
    pub source: ModelFieldValueSource,
    #[serde(rename = "@vector", default)]
    pub vector: Vec<f64>,
}

impl ModelVectorValue {
    pub fn new(vector: Vec<f64>, source: Option<ModelFieldValueSource>) -> Self {
        Self {
            field_type: type_vector_value(),
            source: source.unwrap_or_default(),
            vector,
        }
    }

    pub fn value(&self) -> &[f64] {
        &self.vector
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelRefBase {
    #[serde(rename = "@type", default = "type_ref_base")]
    pub field_type: String,
    #[serde(rename = "@source", default = "default_source")]
    pub source: ModelFieldValueSource,
    #[serde(rename = "@ref")]
    pub reference: String,
}

impl ModelRefBase {
    pub fn new(reference: impl Into<String>, source: Option<ModelFieldValueSource>) -> Self {
        Self {
            field_type: type_ref_base(),
            source: source.unwrap_or_default(),
            reference: reference.into(),
        }
    }

    pub fn value(&self) -> &str {
        &self.reference
    }

    pub fn id(&self) -> &str {
        self.reference.rsplit('/').next().unwrap_or("")
    }
}

const GEO_HASH_BASE32_CODES: &[u8] = b"0123456789bcdefghjkmnpqrstuvwxyz";

/// Compute geohash character precision from a radius in kilometers.
pub fn geo_hash_precision(km: f64) -> usize {
    if km <= 0.00477 {
        9
    } else if km <= 0.0382 {
        8
    } else if km <= 0.153 {
        7
    } else if km <= 1.22 {
        6
    } else if km <= 4.89 {
        5
    } else if km <= 39.1 {
        4
    } else if km <= 156.0 {
        3
    } else if km <= 1250.0 {
        2
    } else {
        1
    }
}

/// Encode latitude/longitude into a base32 geohash string.
pub fn geo_hash_encode(latitude: f64, longitude: f64, number_of_chars: usize) -> String {
    let mut chars = String::with_capacity(number_of_chars);
    let mut bits = 0u8;
    let mut bits_total = 0usize;
    let mut hash_value = 0usize;
    let mut max_lat = 90.0_f64;
    let mut min_lat = -90.0_f64;
    let mut max_lon = 180.0_f64;
    let mut min_lon = -180.0_f64;

    while chars.len() < number_of_chars {
        if bits_total % 2 == 0 {
            let mid = (max_lon + min_lon) / 2.0;
            if longitude > mid {
                hash_value = (hash_value << 1) + 1;
                min_lon = mid;
            } else {
                hash_value <<= 1;
                max_lon = mid;
            }
        } else {
            let mid = (max_lat + min_lat) / 2.0;
            if latitude > mid {
                hash_value = (hash_value << 1) + 1;
                min_lat = mid;
            } else {
                hash_value <<= 1;
                max_lat = mid;
            }
        }
        bits += 1;
        bits_total += 1;
        if bits == 5 {
            chars.push(GEO_HASH_BASE32_CODES[hash_value] as char);
            bits = 0;
            hash_value = 0;
        }
    }

    chars
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_and_timestamp_round_trip() {
        let counter = ModelCounter::new(10, 5, Some(ModelFieldValueSource::Server));
        assert_eq!(counter.value(), 15);
        let json = serde_json::to_value(&counter).unwrap();
        assert_eq!(json["@type"], "ModelCounter");
        assert_eq!(json["@source"], "server");
        assert_eq!(json["@value"], 10);
        assert_eq!(json["@increment"], 5);
        let decoded: ModelCounter = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, counter);

        let ts = ModelTimestamp::from_millis(1_700_000_000_000, None);
        assert_eq!(ts.time_micros, 1_700_000_000_000_000);
        assert_eq!(ts.millis(), 1_700_000_000_000);
    }

    #[test]
    fn geo_hash_matches_tokyo() {
        let geo = ModelGeoValue::new(35.681236, 139.767125, None);
        let hash = geo.geo_hash();
        assert_eq!(hash.len(), 6);
        assert!(hash.starts_with("xn76ur"));
    }

    #[test]
    fn ref_base_extracts_id() {
        let r = ModelRefBase::new("user/u1/post/p2", None);
        assert_eq!(r.id(), "p2");
    }
}
