// Copyright 2025 The Matrix.org Foundation C.I.C.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Serializable snapshots of in-flight OAuth authorization data.
//!
//! Browser SPAs that perform full-page redirects for the OAuth
//! Authorization Code flow lose the in-memory PKCE verifier stored in
//! [`OAuthAuthData`](super::OAuthAuthData). This module provides a
//! serializable representation that can be persisted (e.g. to
//! `sessionStorage` or IndexedDB) across page loads.

use oauth2::{CsrfToken, PkceCodeVerifier, RedirectUrl};
use ruma::{
    OwnedDeviceId,
    api::client::discovery::get_authorization_server_metadata::v1::AuthorizationServerMetadata,
};
use serde::{Deserialize, Serialize};

use super::AuthorizationValidationData;

/// A serializable snapshot of a single in-flight OAuth authorization.
///
/// Produced by [`OAuth::export_authorization_data()`](super::OAuth::export_authorization_data)
/// and consumed by [`OAuth::restore_authorization_data()`](super::OAuth::restore_authorization_data).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerializedAuthorizationData {
    /// The CSRF state token that keys this authorization in the map.
    pub state: CsrfToken,
    /// The PKCE code verifier secret string.
    pub pkce_verifier_secret: String,
    /// The redirect URI registered for this authorization.
    pub redirect_uri: RedirectUrl,
    /// The device ID used in the authorized scope.
    pub device_id: OwnedDeviceId,
    /// The authorization server metadata.
    pub server_metadata: AuthorizationServerMetadata,
}

impl SerializedAuthorizationData {
    /// Build from the internal map key + value.
    pub(super) fn from_internal(state: CsrfToken, data: &AuthorizationValidationData) -> Self {
        Self {
            state,
            pkce_verifier_secret: data.pkce_verifier.secret().to_owned(),
            redirect_uri: data.redirect_uri.clone(),
            device_id: data.device_id.clone(),
            server_metadata: data.server_metadata.clone(),
        }
    }

    /// Convert back into the internal map key + value.
    pub(super) fn into_internal(self) -> (CsrfToken, AuthorizationValidationData) {
        (
            self.state,
            AuthorizationValidationData {
                server_metadata: self.server_metadata,
                device_id: self.device_id,
                redirect_uri: self.redirect_uri,
                pkce_verifier: PkceCodeVerifier::new(self.pkce_verifier_secret),
            },
        )
    }
}
