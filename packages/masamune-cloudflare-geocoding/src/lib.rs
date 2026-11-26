//! `GeocodingAdapter` trait, `RuntimeGeocodingAdapter`, and `GeocodingHandler`.

use std::rc::Rc;

use async_trait::async_trait;
use masamune_cloudflare_functions::{
    EnvProvider, FunctionsError, FunctionsResult, HttpError, RouteHandler, WorkerRequest,
    WorkerResponse,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GeocodingError {
    #[error("invalid geocoding request: {0}")]
    Invalid(String),
    #[error("geocoding provider error: {0}")]
    Provider(String),
}

pub type GeocodingResult<T> = Result<T, GeocodingError>;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeocodingLocation {
    pub latitude: f64,
    pub longitude: f64,
    pub formatted_address: String,
}

#[async_trait(?Send)]
pub trait GeocodingAdapter {
    async fn forward(&self, address: &str, language: Option<&str>) -> GeocodingResult<Vec<GeocodingLocation>>;
    async fn reverse(
        &self,
        latitude: f64,
        longitude: f64,
        language: Option<&str>,
    ) -> GeocodingResult<Vec<GeocodingLocation>>;
}

/// Deterministic in-memory `GeocodingAdapter` for unit tests.
#[derive(Debug, Clone, Default)]
pub struct RuntimeGeocodingAdapter {
    pub results: Vec<GeocodingLocation>,
}

#[async_trait(?Send)]
impl GeocodingAdapter for RuntimeGeocodingAdapter {
    async fn forward(&self, _address: &str, _language: Option<&str>) -> GeocodingResult<Vec<GeocodingLocation>> {
        Ok(self.results.clone())
    }

    async fn reverse(
        &self,
        _latitude: f64,
        _longitude: f64,
        _language: Option<&str>,
    ) -> GeocodingResult<Vec<GeocodingLocation>> {
        Ok(self.results.clone())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeocodingRequestBody {
    address: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    language: Option<String>,
}

/// Route handler for `POST /geocoding`.
pub struct GeocodingHandler {
    adapter: Rc<dyn GeocodingAdapter>,
}

impl GeocodingHandler {
    pub fn new(adapter: Rc<dyn GeocodingAdapter>) -> Self {
        Self { adapter }
    }
}

#[async_trait(?Send)]
impl RouteHandler for GeocodingHandler {
    async fn handle(
        &self,
        req: WorkerRequest,
        _env: &dyn EnvProvider,
    ) -> FunctionsResult<WorkerResponse> {
        let body: GeocodingRequestBody = req.body_json()?;
        let results = if let Some(addr) = body.address.as_deref().filter(|s| !s.is_empty()) {
            self.adapter
                .forward(addr, body.language.as_deref())
                .await
                .map_err(|e| FunctionsError::Http(HttpError::internal(e.to_string())))?
        } else if let (Some(lat), Some(lng)) = (body.latitude, body.longitude) {
            self.adapter
                .reverse(lat, lng, body.language.as_deref())
                .await
                .map_err(|e| FunctionsError::Http(HttpError::internal(e.to_string())))?
        } else {
            return Err(FunctionsError::Http(HttpError::bad_request(
                "Either `address` or `latitude`/`longitude` is required.",
            )));
        };
        Ok(WorkerResponse::ok_json(&json!({ "results": results })))
    }
}
