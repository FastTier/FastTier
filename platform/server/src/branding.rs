//! White-label branding: a public name and logo for the console.

use axum::extract::State;
use serde_json::json;

use crate::{App, billing::setting, util::*};

pub async fn branding(State(app): State<App>) -> Out {
    let name = setting(&app, "brand_name").await?.unwrap_or_default();
    let logo = setting(&app, "brand_logo_url").await?.unwrap_or_default();
    ok(json!({
        "name": if name.trim().is_empty() { "FastTier".to_string() } else { name },
        "logo_url": logo,
    }))
}
