//! PEP 691 negotiates two formats. The HTML format has two media type aliases.
use http::{HeaderMap, HeaderValue, header};

const JSON: &str = "application/vnd.pypi.simple.v1+json";
const HTML: &str = "application/vnd.pypi.simple.v1+html";
const TEXT: &str = "text/html";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimpleFormat {
    Html,
    Json,
}

impl SimpleFormat {
    pub fn negotiate(headers: &HeaderMap) -> Self {
        Accept::parse(headers).map_or(Self::Html, |accept| accept.preferred())
    }

    pub const fn repr_key(self) -> &'static str {
        match self {
            Self::Html => "simple-html",
            Self::Json => "pep691-json",
        }
    }

    pub const fn accept_header(self) -> &'static str {
        match self {
            Self::Html => "application/vnd.pypi.simple.v1+html, text/html;q=0.9",
            Self::Json => JSON,
        }
    }

    pub const fn content_type(self) -> &'static str {
        match self {
            Self::Html => "text/html; charset=utf-8",
            Self::Json => JSON,
        }
    }

    pub(super) fn from_content_type(value: &str) -> Option<Self> {
        let media = value.split(';').next()?.trim();
        if media.eq_ignore_ascii_case(JSON) || media.eq_ignore_ascii_case("application/json") {
            Some(Self::Json)
        } else if media.eq_ignore_ascii_case(HTML) || media.eq_ignore_ascii_case(TEXT) {
            Some(Self::Html)
        } else {
            None
        }
    }
}

/// At most three recognized media ranges, in decreasing preference order.
#[derive(Clone, Hash, PartialEq, Eq)]
pub(super) struct Accept(Vec<&'static str>);

impl Accept {
    pub(super) fn parse(headers: &HeaderMap) -> Option<Self> {
        if !headers.contains_key(header::ACCEPT) {
            return Some(Self(vec![TEXT, HTML, JSON]));
        }
        let mut ranked = Vec::new();
        for media in [TEXT, HTML, JSON] {
            let (kind, _) = media.split_once('/')?;
            // A specific exclusion takes precedence over a positive wildcard.
            let mut best = None;
            for (order, range) in headers
                .get_all(header::ACCEPT)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|v| v.split(','))
                .enumerate()
            {
                let mut parts = range.split(';');
                let name = parts.next()?.trim();
                let specificity = if name.eq_ignore_ascii_case(media) {
                    2
                } else if name
                    .strip_suffix("/*")
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(kind))
                {
                    1
                } else if name == "*/*" {
                    0
                } else {
                    continue;
                };
                let q = parts
                    .filter_map(|part| part.split_once('='))
                    .find(|(key, _)| key.trim().eq_ignore_ascii_case("q"))
                    .map_or(1.0, |(_, value)| value.trim().parse::<f32>().unwrap_or(0.0));
                let quality = if (0.0..=1.0).contains(&q) {
                    (q * 1000.0).round() as u16
                } else {
                    0
                };
                let rank = (specificity, quality, std::cmp::Reverse(order));
                best = Some(best.map_or(rank, |old| rank.max(old)));
            }
            if let Some((specificity, quality, order)) = best
                && quality > 0
            {
                ranked.push(((quality, specificity, order), media));
            }
        }
        ranked.sort_by_key(|(rank, _)| std::cmp::Reverse(*rank));
        (!ranked.is_empty()).then(|| Self(ranked.into_iter().map(|(_, media)| media).collect()))
    }

    pub(super) fn only(format: SimpleFormat) -> Self {
        match format {
            SimpleFormat::Json => Self(vec![JSON]),
            SimpleFormat::Html => Self(vec![HTML, TEXT]),
        }
    }

    pub(super) fn preferred(&self) -> SimpleFormat {
        if self.0[0] == JSON {
            SimpleFormat::Json
        } else {
            SimpleFormat::Html
        }
    }

    pub(super) fn fallback(&self) -> Option<SimpleFormat> {
        let other = match self.preferred() {
            SimpleFormat::Html => SimpleFormat::Json,
            SimpleFormat::Json => SimpleFormat::Html,
        };
        self.content_type(other, None).map(|_| other)
    }

    pub(super) fn content_type(
        &self,
        format: SimpleFormat,
        upstream: Option<&str>,
    ) -> Option<&'static str> {
        // Preserve the origin's HTML alias when possible. Both aliases
        // describe the same HTML, so a single cached body serves either.
        let vendor_html = upstream
            .and_then(|v| v.split(';').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case(HTML));
        match format {
            SimpleFormat::Html if vendor_html && self.0.contains(&HTML) => Some(HTML),
            SimpleFormat::Json if self.0.contains(&JSON) => Some(JSON),
            SimpleFormat::Html if self.0.contains(&TEXT) => Some(format.content_type()),
            SimpleFormat::Html if self.0.contains(&HTML) => Some(HTML),
            _ => None,
        }
    }

    pub(super) fn upstream(&self) -> HeaderValue {
        // Normalize equivalent requests so coalescing never depends on raw
        // header spelling or includes a format rejected by a waiter.
        let mut value = self.0[0].to_owned();
        for (media, weight) in self.0[1..].iter().zip([";q=0.9", ";q=0.8"]) {
            value.push_str(", ");
            value.push_str(media);
            value.push_str(weight);
        }
        HeaderValue::from_str(&value).expect("static media types")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orders_supported_ranges_by_quality_and_specificity() {
        let mut h = HeaderMap::new();
        h.append(
            header::ACCEPT,
            HeaderValue::from_static("application/vnd.pypi.simple.v1+json;q=0.3"),
        );
        h.append(
            header::ACCEPT,
            HeaderValue::from_static("text/html; Q=0.8, */*;q=0.1"),
        );
        let accept = Accept::parse(&h).unwrap();
        assert_eq!(accept.0, [TEXT, JSON, HTML]);
        h.insert(
            header::ACCEPT,
            HeaderValue::from_static("application/*, application/vnd.pypi.simple.v1+json;q=0"),
        );
        let accept = Accept::parse(&h).unwrap();
        assert_eq!(accept.upstream(), HTML);
        assert_eq!(
            accept.content_type(SimpleFormat::Html, Some(TEXT)),
            Some(HTML)
        );
        assert!(accept.fallback().is_none());
        h.insert(
            header::ACCEPT,
            HeaderValue::from_static("text/html;q=0, */*;q=0, application/xml"),
        );
        assert!(Accept::parse(&h).is_none());
    }
}
