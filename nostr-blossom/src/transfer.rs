//! Streaming and verified blob transfers.

#[cfg(not(target_arch = "wasm32"))]
use bitcoin_hashes::HashEngine;
use bitcoin_hashes::sha256::Hash as Sha256Hash;
use nostr::prelude::{AsyncGetPublicKey, AsyncSignEvent, Timestamp, Url};
use reqwest::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HeaderMap, HeaderValue};
use reqwest::{Body, Response, StatusCode};
#[cfg(not(target_arch = "wasm32"))]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeek, AsyncSeekExt, AsyncWrite, AsyncWriteExt};

use crate::bud01::{BlossomAuthorizationScope, BlossomAuthorizationVerb};
use crate::bud02::BlobDescriptor;
use crate::bud03::extract_sha256;
use crate::client::{BlossomAuthorizationOptions, BlossomClient, BlossomPaymentProof};
use crate::error::{Error, ErrorKind};

pub(crate) struct UploadRequest {
    pub body: Body,
    pub hash: Sha256Hash,
    pub size: u64,
    pub content_type: Option<String>,
}

/// Limits and expected metadata for a complete blob download.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Copy)]
pub struct DownloadOptions {
    /// Maximum accepted bytes, whether or not Content-Length is supplied.
    pub max_bytes: u64,
    /// Size declared by the caller, if known.
    pub expected_size: Option<u64>,
    /// SHA256 declared by the caller, if known.
    pub expected_hash: Option<Sha256Hash>,
    /// Maximum number of same-hash BUD-01 redirects to follow.
    pub max_redirects: usize,
}

/// Metadata computed while streaming a complete blob.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
pub struct DownloadedBlob {
    /// Actual byte length.
    pub size: u64,
    /// SHA256 computed over the full body.
    pub sha256: Sha256Hash,
    /// Content type from the response, if present.
    pub content_type: Option<String>,
}

impl BlossomClient {
    /// Returns whether both BUD-01 feature lists advertise the method at this endpoint.
    pub async fn supports_method(&self, url: Url, method: &reqwest::Method) -> Result<bool, Error> {
        if url.origin() != self.base_url.origin() {
            return Err(Error::with_static_message(
                ErrorKind::Invalid,
                "Foreign endpoint",
            ));
        }
        let response = self
            .client
            .request(reqwest::Method::OPTIONS, url)
            .send()
            .await?;
        Ok(response.status().is_success()
            && ["allow", "access-control-allow-methods"]
                .into_iter()
                .all(|name| {
                    response
                        .headers()
                        .get_all(name)
                        .iter()
                        .filter_map(|value| value.to_str().ok())
                        .flat_map(|list| list.split(','))
                        .any(|name| name.trim() == method.as_str())
                }))
    }

    /// Hashes and streams a seekable blob. The source must remain immutable during the call.
    ///
    /// Uses BUD-13 direct upload when advertised, and the legacy upload endpoint otherwise.
    /// The dispatch callback is called once, immediately before sending the PUT. Dropping
    /// this future aborts the local transfer, but after dispatch remote storage is uncertain.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn upload_seekable<T, R>(
        &self,
        mut reader: R,
        max_bytes: u64,
        content_type: Option<String>,
        authorization: Option<BlossomAuthorizationOptions>,
        signer: Option<&T>,
        on_dispatch: impl FnOnce() -> Result<(), Error>,
    ) -> Result<BlobDescriptor, Error>
    where
        T: AsyncGetPublicKey + AsyncSignEvent,
        R: AsyncRead + AsyncSeek + Send + Unpin + 'static,
    {
        use std::io::SeekFrom;
        use tokio_util::io::ReaderStream;

        reader.seek(SeekFrom::Start(0)).await?;
        let mut digest = Sha256Hash::engine();
        let mut buffer = vec![0; 64 * 1024];
        let mut size = 0_u64;
        loop {
            let count = reader.read(&mut buffer).await?;
            if count == 0 {
                break;
            }
            size = check_size(size, count, max_bytes, None)?;
            digest.input(&buffer[..count]);
        }
        let hash = Sha256Hash::from_engine(digest);
        reader.seek(SeekFrom::Start(0)).await?;
        let direct = self.base_url.join(&hash.to_string())?;
        let url = if self
            .supports_method(direct.clone(), &reqwest::Method::PUT)
            .await
            .unwrap_or(false)
        {
            direct
        } else {
            self.base_url.join("upload")?
        };
        let body = Body::wrap_stream(ReaderStream::new(reader.take(size)));
        self.send_upload(
            url,
            UploadRequest {
                body,
                hash,
                size,
                content_type,
            },
            authorization,
            signer,
            None,
            on_dispatch,
        )
        .await
    }

    pub(crate) async fn send_upload<T>(
        &self,
        url: Url,
        upload: UploadRequest,
        authorization: Option<BlossomAuthorizationOptions>,
        signer: Option<&T>,
        payment: Option<&BlossomPaymentProof>,
        on_dispatch: impl FnOnce() -> Result<(), Error>,
    ) -> Result<BlobDescriptor, Error>
    where
        T: AsyncGetPublicKey + AsyncSignEvent,
    {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_LENGTH, HeaderValue::from(upload.size));
        headers.insert(
            "X-SHA-256",
            HeaderValue::from_str(&upload.hash.to_string())?,
        );
        if let Some(content_type) = upload.content_type {
            headers.insert(CONTENT_TYPE, HeaderValue::from_str(&content_type)?);
        }
        Self::add_payment_header(&mut headers, payment)?;
        if let Some(signer) = signer {
            let domain = self.base_url.domain().ok_or_else(|| {
                Error::with_static_message(
                    ErrorKind::Invalid,
                    "Upload authorization requires a server domain",
                )
            })?;
            let default = self.default_auth(
                BlossomAuthorizationVerb::Upload,
                "Authorize Blossom blob upload",
                BlossomAuthorizationScope::ServerDomainsAndBlobSha256Hashes {
                    domains: vec![domain.trim_end_matches('.').to_owned()],
                    hashes: vec![upload.hash],
                },
            );
            let authorization = authorization
                .map(|options| Self::update_authorization_fixture(&default, options))
                .unwrap_or(default);
            if authorization.expiration <= Timestamp::now() {
                return Err(Error::with_static_message(
                    ErrorKind::Invalid,
                    "Upload authorization expired",
                ));
            }
            headers.insert(
                AUTHORIZATION,
                Self::build_auth_header(signer, authorization).await?,
            );
        }

        let request = self
            .client
            .put(url)
            .headers(headers)
            .body(upload.body)
            .build()?;
        on_dispatch()?;
        #[cfg_attr(target_arch = "wasm32", allow(unused_mut))]
        let mut response = self
            .client
            .execute(request)
            .await
            .map_err(|error| Error::new(ErrorKind::UploadUncertain, error))?;
        match response.status() {
            StatusCode::OK | StatusCode::CREATED => {}
            StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::PAYMENT_REQUIRED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::METHOD_NOT_ALLOWED
            | StatusCode::CONFLICT
            | StatusCode::LENGTH_REQUIRED
            | StatusCode::PAYLOAD_TOO_LARGE
            | StatusCode::UNSUPPORTED_MEDIA_TYPE
            | StatusCode::TOO_MANY_REQUESTS => {
                return Err(Error::new(
                    ErrorKind::UploadRejected,
                    Error::response("Failed to upload blob", response),
                ));
            }
            _ => {
                return Err(Error::new(
                    ErrorKind::UploadUncertain,
                    Error::response("Failed to confirm upload", response),
                ));
            }
        }

        const MAX_DESCRIPTOR_BYTES: usize = 64 * 1024;
        #[cfg(not(target_arch = "wasm32"))]
        let mut data = Vec::new();
        #[cfg(not(target_arch = "wasm32"))]
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| Error::new(ErrorKind::UploadUncertain, error))?
        {
            if chunk.len() > MAX_DESCRIPTOR_BYTES - data.len() {
                return Err(Error::with_static_message(
                    ErrorKind::UploadUncertain,
                    "Upload descriptor exceeds limit",
                ));
            }
            data.extend_from_slice(&chunk);
        }
        #[cfg(target_arch = "wasm32")]
        let data = response
            .bytes()
            .await
            .map_err(|error| Error::new(ErrorKind::UploadUncertain, error))?;
        if data.len() > MAX_DESCRIPTOR_BYTES {
            return Err(Error::with_static_message(
                ErrorKind::UploadUncertain,
                "Upload descriptor exceeds limit",
            ));
        }
        let descriptor: BlobDescriptor = serde_json::from_slice(&data)
            .map_err(|error| Error::new(ErrorKind::UploadUncertain, error))?;
        if descriptor.sha256 != upload.hash
            || descriptor.size != upload.size
            || extract_sha256(descriptor.url.path()) != Some(upload.hash)
        {
            return Err(Error::with_static_message(
                ErrorKind::UploadUncertain,
                "Upload descriptor does not match blob",
            ));
        }
        Ok(descriptor)
    }

    /// Streams a complete blob to a writer and verifies the expected hash and size.
    ///
    /// The admission callback is invoked before each request, including redirects.
    /// The caller must discard the output on error or cancellation.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn download_to<W>(
        &self,
        url: Url,
        mut writer: W,
        options: DownloadOptions,
        admit: impl Fn(&Url) -> bool,
    ) -> Result<DownloadedBlob, Error>
    where
        W: AsyncWrite + Unpin,
    {
        check_size(
            options.expected_size.unwrap_or_default(),
            0,
            options.max_bytes,
            None,
        )?;
        let mut headers = HeaderMap::new();
        headers.insert(
            reqwest::header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        let mut response = self
            .get_response(
                url,
                headers,
                options.expected_hash,
                options.max_redirects,
                admit,
                None,
            )
            .await?;
        if response.status() != StatusCode::OK {
            return Err(Error::response("Failed to download blob", response));
        }
        let declared = response.content_length();
        if let Some(size) = declared {
            check_size(size, 0, options.max_bytes, options.expected_size)?;
            if options
                .expected_size
                .is_some_and(|expected| size != expected)
            {
                return Err(integrity_error());
            }
        }
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let mut size = 0;
        let mut digest = Sha256Hash::engine();
        let expected_size = options.expected_size.or(declared);
        while let Some(chunk) = response.chunk().await? {
            size = check_size(size, chunk.len(), options.max_bytes, expected_size)?;
            digest.input(&chunk);
            writer.write_all(&chunk).await?;
        }
        let sha256 = Sha256Hash::from_engine(digest);
        if expected_size.is_some_and(|expected| expected != size)
            || options
                .expected_hash
                .is_some_and(|expected| expected != sha256)
        {
            return Err(integrity_error());
        }
        writer.flush().await?;
        Ok(DownloadedBlob {
            size,
            sha256,
            content_type,
        })
    }

    pub(crate) async fn get_response(
        &self,
        mut url: Url,
        mut headers: HeaderMap,
        hash: Option<Sha256Hash>,
        max_redirects: usize,
        admit: impl Fn(&Url) -> bool,
        payment: Option<&BlossomPaymentProof>,
    ) -> Result<Response, Error> {
        let mut trusted = true;
        for hop in 0..=max_redirects {
            if !admit(&url) {
                return Err(Error::with_static_message(
                    ErrorKind::Invalid,
                    "URL rejected by transport policy",
                ));
            }
            let response = self
                .client
                .get(url.clone())
                .headers(headers.clone())
                .send()
                .await?;
            if !response.status().is_redirection() {
                return Ok(response);
            }
            if hop == max_redirects
                || !matches!(
                    response.status(),
                    StatusCode::MOVED_PERMANENTLY
                        | StatusCode::FOUND
                        | StatusCode::SEE_OTHER
                        | StatusCode::TEMPORARY_REDIRECT
                        | StatusCode::PERMANENT_REDIRECT
                )
            {
                return Err(Error::with_static_message(
                    ErrorKind::Invalid,
                    "Blob redirect is not permitted",
                ));
            }
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .ok_or_else(|| {
                    Error::with_static_message(ErrorKind::Invalid, "Missing blob redirect Location")
                })?;
            let next = url.join(location.to_str()?)?;
            if hash.is_none() || extract_sha256(next.path()) != hash {
                return Err(Error::with_static_message(
                    ErrorKind::Integrity,
                    "Blob redirect must preserve SHA256",
                ));
            }
            trusted &= url.origin() == next.origin() && next.scheme() == "https";
            if !trusted {
                headers.remove(AUTHORIZATION);
                if let Some(payment) = payment {
                    headers.remove(format!("X-{}", payment.method).as_str());
                }
            }
            url = next;
        }
        unreachable!("inclusive loop always runs")
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn check_size(total: u64, chunk: usize, limit: u64, expected: Option<u64>) -> Result<u64, Error> {
    let total = total
        .checked_add(chunk as u64)
        .filter(|total| *total <= limit)
        .ok_or_else(|| Error::with_static_message(ErrorKind::Limit, "Blob exceeds byte limit"))?;
    if expected.is_some_and(|size| total > size) {
        return Err(integrity_error());
    }
    Ok(total)
}

#[cfg(not(target_arch = "wasm32"))]
fn integrity_error() -> Error {
    Error::with_static_message(
        ErrorKind::Integrity,
        "Blob does not match expected size or SHA256",
    )
}
