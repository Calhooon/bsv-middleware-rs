//! BRC-104 HTTP transport: header constants and the signed payloads.
//!
//! The helpers follow BRC-104 as the reference's client and middleware
//! implement it (ts-stack `packages/sdk/src/auth/clients/AuthFetch.ts`,
//! `packages/middleware/auth-express-middleware/src/`): each preimage is
//! bsv-rs's own payload ([`HttpRequest::to_payload`],
//! [`HttpResponse::to_payload`]), the request ID first, an absent path,
//! query or body written as the all-ones varint; the signed headers are
//! chosen and sorted as the reference chooses and sorts them.

use std::cmp::Ordering;

use bsv_rs::auth::transports::{HttpRequest, HttpResponse};

/// BRC-104 authentication header names.
pub mod auth_headers {
    pub const VERSION: &str = "x-bsv-auth-version";
    pub const IDENTITY_KEY: &str = "x-bsv-auth-identity-key";
    pub const NONCE: &str = "x-bsv-auth-nonce";
    pub const INITIAL_NONCE: &str = "x-bsv-auth-initial-nonce";
    pub const YOUR_NONCE: &str = "x-bsv-auth-your-nonce";
    pub const SIGNATURE: &str = "x-bsv-auth-signature";
    pub const MESSAGE_TYPE: &str = "x-bsv-auth-message-type";
    pub const REQUEST_ID: &str = "x-bsv-auth-request-id";
    pub const REQUESTED_CERTIFICATES: &str = "x-bsv-auth-requested-certificates";
}

/// Deserialized HTTP request data for signature verification.
#[derive(Debug, Clone)]
pub struct HttpRequestData {
    /// 32-byte request correlation ID.
    pub request_id: [u8; 32],
    /// HTTP method (GET, POST, etc.).
    pub method: String,
    /// URL path.
    pub path: String,
    /// The URL's search: its query with the leading `?` (`"?a=1"`), empty
    /// when the URL has no query or an empty one (the URL standard's
    /// `search`, which the reference signs).
    pub search: String,
    /// Headers as (name, value) pairs, as received; the signed ones are
    /// chosen by [`filter_signable_headers`].
    pub headers: Vec<(String, String)>,
    /// Request body bytes.
    pub body: Vec<u8>,
}

impl HttpRequestData {
    /// Combines path and search into a full URL path.
    pub fn url(&self) -> String {
        format!("{}{}", self.path, self.search)
    }

    /// Builds the binary payload for signature verification.
    pub fn to_payload(&self) -> Vec<u8> {
        build_request_payload(
            &self.request_id,
            &self.method,
            &self.path,
            &self.search,
            &self.headers,
            &self.body,
        )
    }
}

/// HTTP response data for signature construction.
#[derive(Debug, Clone)]
pub struct HttpResponseData {
    /// 32-byte request correlation ID (must match request).
    pub request_id: [u8; 32],
    /// HTTP status code.
    pub status: u16,
    /// Response headers as (name, value) pairs, as sent; the signed ones are
    /// the `x-bsv-*` headers (not `x-bsv-auth*`) and `authorization`.
    pub headers: Vec<(String, String)>,
    /// Response body bytes.
    pub body: Vec<u8>,
}

impl HttpResponseData {
    /// Builds the binary payload for response signing: bsv-rs's
    /// [`HttpResponse`] payload over the signed headers, sorted as the
    /// reference sorts them (its `buildResponsePayload`).
    pub fn to_payload(&self) -> Vec<u8> {
        let mut headers: Vec<(String, String)> = self
            .headers
            .iter()
            .filter_map(|(key, value)| {
                let lower = key.to_lowercase();
                ((lower.starts_with("x-bsv-") || lower == "authorization")
                    && !lower.starts_with("x-bsv-auth"))
                .then(|| (lower, value.clone()))
            })
            .collect();
        headers.sort_by(|(a, _), (b, _)| reference_order(a, b));
        HttpResponse {
            request_id: self.request_id,
            status: self.status,
            headers,
            body: self.body.clone(),
        }
        .to_payload()
    }
}

/// Builds a binary request payload for BRC-104 signature verification.
///
/// bsv-rs's [`HttpRequest`] payload: request_id(32) || method || path ||
/// search || signed headers || body, each varint-length-prefixed, an empty
/// path, search or body written as the all-ones varint. `search` is the
/// URL's search with its leading `?` ([`HttpRequestData::search`]); the
/// signed headers are [`filter_signable_headers`] of `headers`.
pub fn build_request_payload(
    request_id: &[u8; 32],
    method: &str,
    path: &str,
    search: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Vec<u8> {
    HttpRequest {
        request_id: *request_id,
        method: method.to_string(),
        path: path.to_string(),
        search: search.to_string(),
        headers: filter_signable_headers(headers),
        body: body.to_vec(),
    }
    .to_payload()
}

/// The request headers that are signed, in the order they are signed.
///
/// As the reference's middleware chooses them (`writeRequestHeadersToWriter`):
/// - `x-bsv-*`, except any name starting `x-bsv-auth`
/// - `authorization`
/// - `content-type`, as the reference's `authenticatedContentType`: the
///   media type alone (trimmed as ECMAScript trims), except
///   `multipart/form-data` in any case, whose value is signed whole
///
/// Names are lower-cased and sorted as the reference sorts them
/// (`localeCompare`, see [`reference_order`]).
pub fn filter_signable_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut result = Vec::new();
    for (key, value) in headers {
        let lower = key.to_lowercase();
        if lower.starts_with("x-bsv-auth") {
            continue;
        }
        if lower.starts_with("x-bsv-") || lower == "authorization" {
            result.push((lower, value.clone()));
        } else if lower == "content-type" {
            let media_type = js_trim(value.split(';').next().unwrap_or(value));
            let signed = if media_type.to_lowercase() == "multipart/form-data" {
                value.clone()
            } else {
                media_type.to_string()
            };
            result.push((lower, signed));
        }
    }
    result.sort_by(|(a, _), (b, _)| reference_order(a, b));
    result
}

/// ECMAScript's `String.prototype.trim`: Unicode's `White_Space` with
/// U+FEFF and without U+0085.
fn js_trim(value: &str) -> &str {
    value.trim_matches(|c: char| c == '\u{feff}' || (c.is_whitespace() && c != '\u{85}'))
}

/// The order the reference sorts header names in, `a.localeCompare(b)`
/// under the root collation, for the characters a header name holds: each
/// character's primary weight (bsv-rs's collation table, `collation_latin1.txt`,
/// for the token's punctuation, the digits and the small letters), compared
/// in turn, a shorter name first; then the bytes. A character outside those
/// sorts after them by its code point.
fn reference_order(a: &str, b: &str) -> Ordering {
    fn weight(c: char) -> u32 {
        match c {
            '_' => 8,
            '-' => 9,
            '!' => 13,
            '.' => 17,
            '\'' => 19,
            '*' => 32,
            '&' => 35,
            '#' => 36,
            '%' => 37,
            '`' => 38,
            '^' => 40,
            '+' => 47,
            '|' => 55,
            '~' => 57,
            '$' => 61,
            '0'..='9' => 64 + (c as u32 - '0' as u32),
            'a'..='z' => 74 + (c as u32 - 'a' as u32),
            other => 1000 + other as u32,
        }
    }
    a.chars()
        .map(weight)
        .cmp(b.chars().map(weight))
        .then_with(|| a.cmp(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bsv_rs::primitives::to_var_int;

    // The three tests below ran the transport's own `write_varint`, deleted
    // in 0.5.0 for bsv-rs's `to_var_int`; they now hold the bytes the payload
    // writes through bsv-rs to the same values.
    #[test]
    fn test_write_varint_small() {
        assert_eq!(to_var_int(0), vec![0]);
        assert_eq!(to_var_int(1), vec![1]);
        assert_eq!(to_var_int(252), vec![252]);
    }

    #[test]
    fn test_write_varint_medium() {
        let result = to_var_int(253);
        assert_eq!(result[0], 253);
        assert_eq!(result.len(), 3);
    }

    /// The request preimage is the key library's `HttpRequest` payload: the
    /// request ID first (no byte before it), and an absent path, query or
    /// body written as the all-ones varint, as the reference writes them.
    #[test]
    fn an_empty_request_is_the_key_librarys_payload_with_absent_fields() {
        let payload = build_request_payload(&[7u8; 32], "GET", "", "", &[], &[]);
        let absent = [0xFFu8; 9];
        let expected = [
            &[7u8; 32][..],
            &[3],
            b"GET",
            &absent,
            &absent,
            &[0],
            &absent,
        ]
        .concat();
        assert_eq!(payload, expected);
        let library = bsv_rs::auth::transports::HttpRequest {
            request_id: [7u8; 32],
            method: "GET".into(),
            path: String::new(),
            search: String::new(),
            headers: vec![],
            body: vec![],
        };
        assert_eq!(payload, library.to_payload());
    }

    /// The signed request headers are sorted by name as the reference sorts
    /// them (`localeCompare`): the low line before the hyphen, punctuation
    /// before digits, digits before letters; their values unchanged.
    #[test]
    fn signed_request_headers_are_in_the_references_order() {
        let headers: Vec<(String, String)> = [
            ("X-Bsv-Zed", "z"),
            ("x-bsv-a1", "digit"),
            ("Content-Type", "text/plain; charset=utf-8"),
            ("x-bsv-a-b", "hyphen"),
            ("accept", "*/*"),
            ("Authorization", "t"),
            ("x-bsv-a_b", "low line"),
            ("x-bsv-authx", "not signed: x-bsv-auth"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let names: Vec<String> = filter_signable_headers(&headers)
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert_eq!(
            names,
            [
                "authorization",
                "content-type",
                "x-bsv-a_b",
                "x-bsv-a-b",
                "x-bsv-a1",
                "x-bsv-zed"
            ]
        );
    }

    /// The response preimage is the key library's `HttpResponse` payload:
    /// its `x-bsv-*` headers (not `x-bsv-auth*`) and `authorization`, sorted
    /// as the reference sorts them; no content type; an empty body absent.
    #[test]
    fn a_response_signs_its_x_bsv_and_authorization_headers_in_order() {
        let response = HttpResponseData {
            request_id: [9u8; 32],
            status: 402,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("X-Bsv-Payment-Version".into(), "1.0".into()),
                ("x-bsv-auth-nonce".into(), "n".into()),
                ("authorization".into(), "t".into()),
                ("x-bsv-a-b".into(), "hyphen".into()),
                ("x-bsv-a_b".into(), "low line".into()),
            ],
            body: vec![],
        };
        let library = bsv_rs::auth::transports::HttpResponse {
            request_id: [9u8; 32],
            status: 402,
            headers: vec![
                ("authorization".into(), "t".into()),
                ("x-bsv-a_b".into(), "low line".into()),
                ("x-bsv-a-b".into(), "hyphen".into()),
                ("x-bsv-payment-version".into(), "1.0".into()),
            ],
            body: vec![],
        };
        assert_eq!(response.to_payload(), library.to_payload());
    }

    /// The content type is signed as the reference's
    /// `authenticatedContentType`: trimmed as ECMAScript trims (U+FEFF too),
    /// `multipart/form-data` whole.
    #[test]
    fn a_content_type_is_trimmed_as_the_reference_trims_it() {
        let signed = |value: &str| {
            filter_signable_headers(&[("content-type".to_string(), value.to_string())]).remove(0)
        };
        assert_eq!(
            signed("\u{feff}application/json\u{feff}; charset=utf-8").1,
            "application/json"
        );
        assert_eq!(
            signed("\u{feff}multipart/form-data\u{feff}; boundary=b").1,
            "\u{feff}multipart/form-data\u{feff}; boundary=b"
        );
        assert_eq!(
            signed("\u{85}text/plain\u{85}; charset=utf-8").1,
            "\u{85}text/plain\u{85}"
        );
    }

    #[test]
    fn test_filter_signable_headers() {
        let headers = vec![
            ("x-bsv-payment".to_string(), "data".to_string()),
            ("x-bsv-auth-signature".to_string(), "sig".to_string()),
            ("authorization".to_string(), "Bearer tok".to_string()),
            (
                "content-type".to_string(),
                "application/json; charset=utf-8".to_string(),
            ),
            ("x-random".to_string(), "ignored".to_string()),
        ];
        let result = filter_signable_headers(&headers);
        assert_eq!(result.len(), 3);
        // In the reference's order, not the order received.
        assert_eq!(result[0].0, "authorization");
        assert_eq!(result[1].0, "content-type");
        assert_eq!(result[1].1, "application/json"); // params stripped
        assert_eq!(result[2].0, "x-bsv-payment");
    }

    #[test]
    fn a_multipart_content_type_is_signed_whole_and_another_by_its_media_type() {
        let signed = |value: &str| {
            filter_signable_headers(&[("Content-Type".to_string(), value.to_string())]).remove(0)
        };
        for whole in [
            "multipart/form-data; boundary=XyZb0undary",
            "Multipart/Form-Data ; boundary=\"a b\"",
        ] {
            assert_eq!(
                signed(whole),
                ("content-type".to_string(), whole.to_string())
            );
        }
        for (value, media_type) in [
            ("application/json; charset=utf-8", "application/json"),
            ("text/plain", "text/plain"),
            ("application/octet-stream ;x=1", "application/octet-stream"),
        ] {
            assert_eq!(
                signed(value),
                ("content-type".to_string(), media_type.to_string())
            );
        }
    }

    #[test]
    fn test_http_request_data_url() {
        let data = HttpRequestData {
            request_id: [0u8; 32],
            method: "GET".to_string(),
            path: "/api/test".to_string(),
            search: "?foo=bar".to_string(),
            headers: vec![],
            body: vec![],
        };
        assert_eq!(data.url(), "/api/test?foo=bar");
    }

    #[test]
    fn test_http_request_data_url_no_search() {
        let data = HttpRequestData {
            request_id: [0u8; 32],
            method: "GET".to_string(),
            path: "/api/test".to_string(),
            search: "".to_string(),
            headers: vec![],
            body: vec![],
        };
        assert_eq!(data.url(), "/api/test");
    }

    /// The signed lists are the key library's
    /// (`bsv_rs::auth::transports::signed_request_headers`,
    /// `signed_response_headers`) wherever both rules take the headers:
    /// any case, any order, the content type's forms. They differ in two
    /// places, held here: a signed name given twice is signed twice here,
    /// as the reference's client signs it, where the key library refuses
    /// the list; a header whose name only begins `content-type` is not
    /// signed here, as the reference's middleware reads the content type
    /// by its exact name, where the key library signs it.
    #[test]
    fn the_signed_lists_are_the_key_librarys_where_both_rules_take_them() {
        use bsv_rs::auth::transports::{signed_request_headers, signed_response_headers};
        let owned = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect()
        };
        let sets: [&[(&str, &str)]; 5] = [
            &[],
            &[
                ("X-Bsv-Zed", "z"),
                ("x-bsv-a1", "digit"),
                ("Authorization", "t"),
                ("x-bsv-a-b", "hyphen"),
                ("Accept", "*/*"),
                ("x-bsv-a_b", "low line"),
                ("x-bsv-authx", "auth"),
                ("Content-Type", " application/json ; charset=utf-8"),
            ],
            &[(
                "content-type",
                "\u{feff}Multipart/Form-Data\u{feff}; boundary=b",
            )],
            &[
                ("CONTENT-TYPE", "\u{85}text/plain\u{85}; q=1"),
                ("x-bsv-payment", "p"),
            ],
            &[
                ("x-bsv-auth-nonce", "n"),
                ("host", "h"),
                ("X-BSV-Z.Y", "dot"),
            ],
        ];
        for set in sets {
            let headers = owned(set);
            assert_eq!(
                filter_signable_headers(&headers),
                signed_request_headers(set.iter().copied()).unwrap(),
                "{set:?}"
            );
            let ours = HttpResponseData {
                request_id: [1u8; 32],
                status: 200,
                headers: headers.clone(),
                body: b"{}".to_vec(),
            };
            let library = HttpResponse {
                request_id: [1u8; 32],
                status: 200,
                headers: signed_response_headers(set.iter().copied()).unwrap(),
                body: b"{}".to_vec(),
            };
            assert_eq!(ours.to_payload(), library.to_payload(), "{set:?}");
        }
        let twice = [("X-Bsv-A", "1"), ("x-bsv-a", "2")];
        assert_eq!(filter_signable_headers(&owned(&twice)).len(), 2);
        assert!(signed_request_headers(twice).is_err());
        assert!(signed_response_headers(twice).is_err());
        let prefixed = [("content-type-x", "v")];
        assert!(filter_signable_headers(&owned(&prefixed)).is_empty());
        assert_eq!(signed_request_headers(prefixed).unwrap().len(), 1);
    }
}
