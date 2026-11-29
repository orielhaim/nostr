//! Client helpers for BUD-03 user server lists.

use bitcoin_hashes::sha256::Hash as Sha256Hash;
use nostr::event::Event;
use nostr::types::Url;

/// Returns the ordered server URLs in a kind `10063` server-list event.
pub fn server_urls(event: &Event) -> Vec<Url> {
    event
        .tags
        .iter()
        .filter_map(|tag| {
            let values = tag.as_slice();
            (values.first().map(String::as_str) == Some("server"))
                .then(|| values.get(1))
                .flatten()
                .and_then(|url| Url::parse(url).ok())
        })
        .collect()
}

/// Extracts a content address from the final URL path segment.
///
/// A blob filename consists of a complete SHA256 digest with an optional file
/// extension. Hostnames, query parameters, and opaque asset IDs are ignored.
pub fn extract_sha256(url: &Url) -> Option<Sha256Hash> {
    let filename = url.path_segments()?.next_back()?;
    let hash = match filename.split_once('.') {
        Some((hash, extension)) if !extension.is_empty() => hash,
        Some(_) => return None,
        None => filename,
    };
    hash.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_last_hash_from_non_blossom_url() {
        let first = "ec4425ff5e9446080d2f70440188e3ca5d6da8713db7bdeef73d0ed54d9093f0";
        let last = "b1674191a88ec5cdd733e4240a81803105dc412d6c6708d53ab94fc248f4f553";
        let url = format!("https://cdn.example/{first}/media/{last}.pdf");

        assert_eq!(
            extract_sha256(&Url::parse(&url).unwrap())
                .unwrap()
                .to_string(),
            last
        );
    }

    #[test]
    fn ignores_digests_outside_a_complete_blob_filename() {
        let hash = "b1674191a88ec5cdd733e4240a81803105dc412d6c6708d53ab94fc248f4f553";
        for url in [
            format!("https://cdn.example/{hash}0.png"),
            format!("https://cdn.example/asset-{hash}.png"),
            format!("https://cdn.example/{hash}/image.png"),
            format!("https://cdn.example/image.png?hash={hash}"),
        ] {
            assert!(
                extract_sha256(&Url::parse(&url).unwrap()).is_none(),
                "{url}"
            );
        }
    }
}
