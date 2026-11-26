//! Google Maps Geocoding REST API implementation of `GeocodingAdapter`.

use std::rc::Rc;

use async_trait::async_trait;
use masamune_cloudflare_functions::{HttpClient, HttpRequest};
use masamune_cloudflare_geocoding::{
    GeocodingAdapter, GeocodingError, GeocodingLocation, GeocodingResult,
};
use serde_json::Value;
use url::Url;

pub const GOOGLE_GEOCODING_API_URL: &str = "https://maps.googleapis.com/maps/api/geocode/json";

pub struct GoogleGeocodingAdapter {
    api_key: String,
    http: Rc<dyn HttpClient>,
}

impl GoogleGeocodingAdapter {
    pub fn new(api_key: impl Into<String>, http: Rc<dyn HttpClient>) -> Self {
        Self {
            api_key: api_key.into(),
            http,
        }
    }

    async fn fetch_url(&self, url: Url) -> GeocodingResult<Vec<GeocodingLocation>> {
        let resp = self
            .http
            .send(HttpRequest::get(url.to_string()))
            .await
            .map_err(|e| GeocodingError::Provider(e.to_string()))?;
        if !resp.is_success() {
            return Err(GeocodingError::Provider(format!(
                "Google Geocoding HTTP {}",
                resp.status
            )));
        }
        let body: Value = resp
            .json()
            .map_err(|e| GeocodingError::Provider(e.to_string()))?;
        let mut out = Vec::new();
        if let Some(arr) = body.get("results").and_then(|v| v.as_array()) {
            for item in arr {
                let lat = item
                    .pointer("/geometry/location/lat")
                    .and_then(|v| v.as_f64())
                    .unwrap_or_default();
                let lng = item
                    .pointer("/geometry/location/lng")
                    .and_then(|v| v.as_f64())
                    .unwrap_or_default();
                let addr = item
                    .get("formatted_address")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                out.push(GeocodingLocation {
                    latitude: lat,
                    longitude: lng,
                    formatted_address: addr,
                });
            }
        }
        Ok(out)
    }
}

#[async_trait(?Send)]
impl GeocodingAdapter for GoogleGeocodingAdapter {
    async fn forward(
        &self,
        address: &str,
        language: Option<&str>,
    ) -> GeocodingResult<Vec<GeocodingLocation>> {
        let mut url = Url::parse(GOOGLE_GEOCODING_API_URL)
            .map_err(|e| GeocodingError::Provider(e.to_string()))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("address", address);
            pairs.append_pair("key", &self.api_key);
            if let Some(lang) = language {
                pairs.append_pair("language", lang);
            }
        }
        self.fetch_url(url).await
    }

    async fn reverse(
        &self,
        latitude: f64,
        longitude: f64,
        language: Option<&str>,
    ) -> GeocodingResult<Vec<GeocodingLocation>> {
        let mut url = Url::parse(GOOGLE_GEOCODING_API_URL)
            .map_err(|e| GeocodingError::Provider(e.to_string()))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("latlng", &format!("{latitude},{longitude}"));
            pairs.append_pair("key", &self.api_key);
            if let Some(lang) = language {
                pairs.append_pair("language", lang);
            }
        }
        self.fetch_url(url).await
    }
}
