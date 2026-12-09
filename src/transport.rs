//! BRC-104 HTTP transport: header constants and the signed payloads.
//!
//! The helpers follow BRC-104 as the reference's client and middleware
//! implement it (ts-stack `packages/sdk/src/auth/clients/AuthFetch.ts`,
//! `packages/middleware/auth-express-middleware/src/`): each preimage is
//! bsv-rs's own payload ([`HttpRequest::to_payload`],
//! [`HttpResponse::to_payload`]), the request ID first, an absent path,
//! query or body written as the all-ones varint; the signed headers are
//! the key library's lists ([`signed_request_headers`],
//! [`signed_response_headers`]).

use bsv_rs::auth::transports::{
    signed_request_headers, signed_response_headers, HttpRequest, HttpResponse,
};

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
    ///
    /// # Errors
    ///
    /// The key library's `Error::AuthError` when a signed header name is
    /// given twice ([`filter_signable_headers`]).
    pub fn to_payload(&self) -> bsv_rs::Result<Vec<u8>> {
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
    /// [`HttpResponse`] payload over the key library's
    /// [`signed_response_headers`] of `headers`.
    ///
    /// # Errors
    ///
    /// The key library's `Error::AuthError` when a signed header name is
    /// given twice (in any case): such a response is not signed, and its
    /// host answers an error of its own in its place.
    pub fn to_payload(&self) -> bsv_rs::Result<Vec<u8>> {
        Ok(HttpResponse {
            request_id: self.request_id,
            status: self.status,
            headers: signed_response_headers(
                self.headers.iter().map(|(n, v)| (n.as_str(), v.as_str())),
            )?,
            body: self.body.clone(),
        }
        .to_payload())
    }
}

/// Builds a binary request payload for BRC-104 signature verification.
///
/// bsv-rs's [`HttpRequest`] payload: request_id(32) || method || path ||
/// search || signed headers || body, each varint-length-prefixed, an empty
/// path, search or body written as the all-ones varint. `search` is the
/// URL's search with its leading `?` ([`HttpRequestData::search`]); the
/// signed headers are [`filter_signable_headers`] of `headers`.
///
/// # Errors
///
/// The key library's `Error::AuthError` when a signed header name is given
/// twice ([`filter_signable_headers`]).
pub fn build_request_payload(
    request_id: &[u8; 32],
    method: &str,
    path: &str,
    search: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> bsv_rs::Result<Vec<u8>> {
    Ok(HttpRequest {
        request_id: *request_id,
        method: method.to_string(),
        path: path.to_string(),
        search: search.to_string(),
        headers: filter_signable_headers(headers)?,
        body: body.to_vec(),
    }
    .to_payload())
}

/// The request headers that are signed, in the order they are signed: the
/// key library's [`signed_request_headers`] of `headers`.
///
/// - `x-bsv-*`, except any name starting `x-bsv-auth`
/// - `authorization`
/// - the content type, as the reference's `authenticatedContentType`: the
///   media type alone (trimmed as ECMAScript trims), except
///   `multipart/form-data` in any case, whose value is signed whole. The
///   content type is the header named `content-type` alone: a longer name
///   that begins with it (`Content-Type-Options`) is left out.
///
/// Names are lower-cased and sorted as the reference sorts them
/// (`localeCompare`).
///
/// # Errors
///
/// The key library's `Error::AuthError` ("Authenticated request contains
/// duplicate header: <name>") when a signed name is given twice after
/// lower-casing. A host refuses such a request before it reads its
/// signature, as the reference's middleware refuses it: 400
/// `ERR_AUTH_MALFORMED`, "The authentication request is malformed." (the
/// example server answers so).
pub fn filter_signable_headers(
    headers: &[(String, String)],
) -> bsv_rs::Result<Vec<(String, String)>> {
    signed_request_headers(headers.iter().map(|(n, v)| (n.as_str(), v.as_str())))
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
        let payload = build_request_payload(&[7u8; 32], "GET", "", "", &[], &[]).unwrap();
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
            .unwrap()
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
        assert_eq!(response.to_payload().unwrap(), library.to_payload());
    }

    /// The content type is signed as the reference's
    /// `authenticatedContentType`: trimmed as ECMAScript trims (U+FEFF too),
    /// `multipart/form-data` whole.
    #[test]
    fn a_content_type_is_trimmed_as_the_reference_trims_it() {
        let signed = |value: &str| {
            filter_signable_headers(&[("content-type".to_string(), value.to_string())])
                .unwrap()
                .remove(0)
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
        let result = filter_signable_headers(&headers).unwrap();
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
            filter_signable_headers(&[("Content-Type".to_string(), value.to_string())])
                .unwrap()
                .remove(0)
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

    fn owned(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect()
    }

    /// The low line sorts before the hyphen (`x-bsv-a_b`, `x-bsv-a-b`),
    /// where their bytes sort the other way: the request's preimage is the
    /// one the key library's client signs, its list and its payload.
    #[test]
    fn the_low_line_and_the_hyphen_are_signed_as_the_key_librarys_client_signs_them() {
        use bsv_rs::auth::transports::signed_request_headers;
        let received = [("x-bsv-a-b", "hyphen"), ("X-Bsv-A_B", "low line")];
        let signed = filter_signable_headers(&owned(&received)).unwrap();
        assert_eq!(
            signed,
            [
                ("x-bsv-a_b".to_string(), "low line".to_string()),
                ("x-bsv-a-b".to_string(), "hyphen".to_string()),
            ]
        );
        assert_eq!(signed, signed_request_headers(received).unwrap());
        let request = HttpRequestData {
            request_id: [3u8; 32],
            method: "POST".to_string(),
            path: "/a".to_string(),
            search: String::new(),
            headers: owned(&received),
            body: b"{}".to_vec(),
        };
        let library = HttpRequest {
            request_id: [3u8; 32],
            method: "POST".to_string(),
            path: "/a".to_string(),
            search: String::new(),
            headers: signed_request_headers(received).unwrap(),
            body: b"{}".to_vec(),
        };
        assert_eq!(request.to_payload().unwrap(), library.to_payload());
    }

    /// A request that carries a signed header name twice, in any case, is
    /// refused before its signature is read, as the reference's middleware
    /// refuses it: the key library's error, naming the name.
    #[test]
    fn a_request_carrying_a_signed_header_name_twice_is_refused() {
        for twice in [
            &[("X-Bsv-A", "1"), ("accept", "*/*"), ("x-bsv-a", "2")][..],
            &[("authorization", "a"), ("Authorization", "b")],
            &[
                ("content-type", "text/plain"),
                ("Content-Type", "text/html"),
            ],
        ] {
            let headers = owned(twice);
            let refused = filter_signable_headers(&headers).unwrap_err();
            assert!(
                matches!(&refused, bsv_rs::Error::AuthError(words)
                    if words.starts_with("Authenticated request contains duplicate header: ")),
                "{twice:?}: {refused}"
            );
            let request = HttpRequestData {
                request_id: [4u8; 32],
                method: "GET".to_string(),
                path: "/".to_string(),
                search: String::new(),
                headers: headers.clone(),
                body: vec![],
            };
            assert!(request.to_payload().is_err(), "{twice:?}");
            assert!(
                build_request_payload(&[4u8; 32], "GET", "/", "", &headers, &[]).is_err(),
                "{twice:?}"
            );
        }
    }

    /// A response whose host gave a signed header name twice is not signed:
    /// its payload is the key library's error, and no preimage is built.
    #[test]
    fn a_response_carrying_a_signed_header_name_twice_is_not_signed() {
        let response = HttpResponseData {
            request_id: [5u8; 32],
            status: 200,
            headers: owned(&[("X-Bsv-A", "1"), ("x-bsv-a", "2")]),
            body: b"{}".to_vec(),
        };
        assert!(matches!(
            response.to_payload(),
            Err(bsv_rs::Error::AuthError(_))
        ));
    }

    /// The content type is the header named `content-type` alone, as the
    /// reference reads it: a longer name that begins with it
    /// (`Content-Type-Options`) is not in the signed list, alone or beside
    /// the content type.
    #[test]
    fn a_name_that_begins_content_type_is_not_the_content_type() {
        let alone = filter_signable_headers(&owned(&[
            ("Content-Type-Options", "nosniff; x=1"),
            ("x-bsv-b", "b"),
        ]))
        .unwrap();
        assert_eq!(alone, [("x-bsv-b".to_string(), "b".to_string())]);

        let beside = filter_signable_headers(&owned(&[
            ("Content-Type-Options", "nosniff"),
            ("Content-Type", "application/json; charset=utf-8"),
            ("x-bsv-b", "b"),
        ]))
        .unwrap();
        assert_eq!(
            beside,
            [
                ("content-type".to_string(), "application/json".to_string()),
                ("x-bsv-b".to_string(), "b".to_string()),
            ]
        );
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
}
