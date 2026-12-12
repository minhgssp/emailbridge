use axum::body::Body;
use axum::http::{header, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "../../web/dist"]
pub struct WebAssets;

pub async fn serve_index() -> Response {
    serve_embedded_path("index.html")
}

pub async fn serve_static_fallback(uri: Uri) -> Response {
    let raw_path = uri.path().trim_start_matches('/');
    if raw_path.starts_with("api/") || raw_path == "api" || raw_path == "health" {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    if raw_path.is_empty() {
        return serve_embedded_path("index.html");
    }
    if WebAssets::get(raw_path).is_some() {
        return serve_embedded_path(raw_path);
    }
    if raw_path.starts_with("assets/") {
        return (StatusCode::NOT_FOUND, "asset not found").into_response();
    }
    serve_embedded_path("index.html")
}

fn serve_embedded_path(path: &str) -> Response {
    let Some(file) = WebAssets::get(path) else {
        return (StatusCode::NOT_FOUND, "embedded asset not found").into_response();
    };
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let cache_ctrl = if path == "index.html" {
        "no-cache, no-store, must-revalidate"
    } else {
        "public, max-age=3600"
    };

    let mut resp = Response::new(Body::from(file.data.into_owned()));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(ct) = HeaderValue::from_str(mime.as_ref()) {
        resp.headers_mut().insert(header::CONTENT_TYPE, ct);
    }
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_ctrl),
    );
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp.headers_mut().insert(
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    resp
}
