//! One frozen original source set for simultaneous timestamp/material checks.

use super::Role;
use crate::binary::{
    self, EncodingDeclaration, Location, OwnedBinaryXml, OwnedDecoded, PkiEncoding,
};
use crate::prepare::Prepared;
use crate::xml::{Access, AccessError, Name, Snapshot, Xml};
use structured_asn1::{
    Encoding, Reader,
    memory::{MemoryError, Work},
};
use structured_cms::timestamp::Token;

/// Explicit envelope admission, selected by the caller, never by XML content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenProfile {
    /// RFC5652 BER envelope, independently reporting the XML declaration.
    Cms,
    /// EN319132-1 §5.1.3 declaration-driven admission; absence selects DER.
    /// CER, PER and XER remain unsupported by this parser.
    Etsi,
}

/// Declaration admission is independent of timestamp mathematics and trust.
/// `Matches` means the existing CMS Token reader accepts that encoding; it
/// does not clear readable token faults or validate every opaque ANY value.
#[derive(Debug)]
pub enum EncodingConformance {
    /// The declared encoding's CMS envelope reader accepted the original bytes.
    Matches,
    /// That reader refused syntax; the CMS profile still read the BER envelope.
    Mismatch(structured_cms::Error),
    /// No canonical checker exists for this encoding. BER success is not CER
    /// conformance (X.690 §9); callers must not count this as a match.
    Unchecked(PkiEncoding),
}

/// Independently retained original XML token source. There are no internal
/// borrowed pointers, re-encoding, copied parser or reset source ceilings.
pub struct TokenSource<N, D, G> {
    location: Location<N, D, G>,
    signature: N,
    property: N,
    role: Role,
    stamp: usize,
    ordinal: usize,
    encoding: Encoding,
    declaration: EncodingDeclaration,
    conformance: EncodingConformance,
    source: OwnedDecoded,
}
impl<N: Copy, D: Copy, G: Copy> TokenSource<N, D, G> {
    /// Original absent or explicit XML Encoding declaration.
    #[must_use]
    pub fn declaration(&self) -> EncodingDeclaration {
        self.declaration
    }
    /// Separate envelope declaration result. No resource refusal is retained
    /// here: it terminates the complete pool before the visitor is called.
    #[must_use]
    pub fn encoding_conformance(&self) -> &EncodingConformance {
        &self.conformance
    }
    /// Original root or nested signature owning this timestamp input.
    #[must_use]
    pub fn signature(&self) -> N {
        self.signature
    }
    /// Actual original token enclosure and source generation.
    #[must_use]
    pub fn location(&self) -> Location<N, D, G> {
        self.location
    }
    /// Original timestamp property, separately from its encoded token element.
    #[must_use]
    pub fn property(&self) -> N {
        self.property
    }
    /// Actual common input role of the enclosing timestamp property.
    #[must_use]
    pub fn role(&self) -> Role {
        self.role
    }
    /// Ordinal in the frozen property set: prepared root properties followed by
    /// child properties in original depth-first counter order.
    #[must_use]
    pub fn stamp_index(&self) -> usize {
        self.stamp
    }
    /// Original token ordinal within that timestamp property.
    #[must_use]
    pub fn token_index(&self) -> usize {
        self.ordinal
    }
    /// Original decoded buffer, unchanged and not a physical XML byte range.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.source.bytes
    }
}

/// A decoded token awaiting CMS admission. Only a successful reading
/// exposes the [`TokenSource`] and its encoding verdict.
pub struct RetainedSource<N, D, G>(TokenSource<N, D, G>);

/// One parsed CMS token borrowing its immutable source and query context.
/// Keep this value while collecting certificates and checking the token.
pub struct RetainedReading<'source, N, D, G> {
    source: &'source TokenSource<N, D, G>,
    reading: TokenReading<'source>,
}

type ReadingResult<'source, N, D, G, V = core::convert::Infallible> = Result<
    RetainedReading<'source, N, D, G>,
    TokenPipelineError<core::convert::Infallible, V, N, D, G>,
>;

impl<'source, N, D, G> RetainedReading<'source, N, D, G> {
    /// Borrow the same source and reading without parsing or allocating.
    #[must_use]
    pub fn entry(&self) -> TokenEntry<'_, 'source, N, D, G> {
        TokenEntry {
            source: self.source,
            reading: &self.reading,
        }
    }
}

impl<N: Copy, D: Copy, G: Copy> RetainedSource<N, D, G> {
    /// Original decoded bytes, including those of an unreadable token.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.0.bytes()
    }

    /// Original XML enclosure.
    #[must_use]
    pub fn location(&self) -> Location<N, D, G> {
        self.0.location()
    }

    /// Ordinal of the original timestamp property, counting failed properties.
    #[must_use]
    pub fn stamp_index(&self) -> usize {
        self.0.stamp_index()
    }

    /// Original position within the property, including XML placeholders.
    #[must_use]
    pub fn token_index(&self) -> usize {
        self.0.token_index()
    }

    /// Parse once under the original limits and this operation. Only a
    /// non-terminal CMS syntax error is local to this token.
    pub fn read_in<'source>(
        &'source self,
        operation: &Reader<'source>,
    ) -> ReadingResult<'source, N, D, G> {
        self.read(operation)
    }

    fn read<'source, V>(
        &'source self,
        operation: &Reader<'source>,
    ) -> ReadingResult<'source, N, D, G, V> {
        Ok(RetainedReading {
            source: &self.0,
            reading: self.0.read_token(operation)?,
        })
    }

    /// Read one retained source under its original limits and this operation.
    /// The entry is scoped to the call. Material inspected through the entry
    /// can borrow the retained source for the full query lifetime.
    ///
    /// # Errors
    /// A local CMS syntax failure is a `Token` error with a non-terminal
    /// cause. Reader, terminal CMS and visitor failures must be propagated.
    pub fn with_entry_in<'source, R, VE>(
        &'source self,
        operation: &Reader<'source>,
        visit: impl FnOnce(TokenEntry<'_, 'source, N, D, G>) -> Result<R, VE>,
    ) -> Result<R, TokenPipelineError<core::convert::Infallible, VE, N, D, G>> {
        visit(self.read(operation)?.entry()).map_err(TokenPipelineError::Visitor)
    }
}

impl<N: Copy, D: Copy, G: Copy> TokenSource<N, D, G> {
    fn read_token<'source, E, VE>(
        &'source self,
        operation: &Reader<'source>,
    ) -> Result<TokenReading<'source>, TokenPipelineError<E, VE, N, D, G>> {
        let mut reader = self
            .source
            .reader_in(operation, self.encoding)
            .map_err(|cause| TokenPipelineError::Reader {
                location: self.location,
                cause,
            })?;
        let token = Token::read_from(&mut reader).map_err(|cause| TokenPipelineError::Token {
            location: self.location,
            cause,
        })?;
        Ok(TokenReading { reader, token })
    }
}

/// Scoped complete CMS token together with its producing query reader. This
/// is inspection only; readable diagnostics never establish positive evidence.
pub struct TokenReading<'source> {
    reader: Reader<'source>,
    token: Token<'source>,
}

/// One inseparable original source/parsed-token pair.
/// Callers cannot attach a parsed token to a different XML enclosure.
#[derive(Clone, Copy)]
pub struct TokenEntry<'view, 'source, N, D, G> {
    pub(super) source: &'view TokenSource<N, D, G>,
    pub(super) reading: &'view TokenReading<'source>,
}
impl<'view, N, D, G> TokenEntry<'view, '_, N, D, G> {
    /// Original decoded source and location of this reading.
    #[must_use]
    pub fn source(&self) -> &'view TokenSource<N, D, G> {
        self.source
    }
}
impl<'view, 'source, N, D, G> TokenEntry<'view, 'source, N, D, G> {
    /// The token and reader borrowing the associated source.
    #[must_use]
    pub fn reading(&self) -> &'view TokenReading<'source> {
        self.reading
    }
}
impl<'source> TokenReading<'source> {
    /// Current operation plus original parser/depth/source coordinate context.
    #[must_use]
    pub fn reader(&self) -> &Reader<'source> {
        &self.reader
    }
    /// Original envelope, retained faults, signer and carried material.
    #[must_use]
    pub fn token(&self) -> &Token<'source> {
        &self.token
    }
}

/// All sources are frozen before any parsed token borrows them. Both slices
/// have identical ordinals; no successfully parsed prefix is returned on failure.
pub struct TokenView<'source, N, D, G> {
    sources: &'source [TokenSource<N, D, G>],
    readings: &'source [TokenReading<'source>],
    snapshot: Snapshot<D, G>,
    signature: N,
}
impl<'source, N, D, G> TokenView<'source, N, D, G> {
    /// Select one original token pair in constant time. This is not a positive
    /// proof or a complete-token census; requirements still bind EVERY token.
    #[must_use]
    pub fn entry(&self, index: usize) -> Option<TokenEntry<'_, 'source, N, D, G>> {
        Some(TokenEntry {
            source: self.sources.get(index)?,
            reading: self.readings.get(index)?,
        })
    }
    /// Independent original source ownership for each corresponding reading.
    #[must_use]
    pub fn sources(&self) -> &'source [TokenSource<N, D, G>] {
        self.sources
    }
    /// All parsed tokens, preserving prepared-property and encapsulated-token order.
    #[must_use]
    pub fn readings(&self) -> &'source [TokenReading<'source>] {
        self.readings
    }
}

impl<'source, N: Copy, D: Copy, G: Copy> TokenView<'source, N, D, G> {
    /// Original source generation, including an empty token-source set.
    #[must_use]
    pub fn snapshot(&self) -> Snapshot<D, G> {
        self.snapshot
    }
    /// Original XML signature whose unsigned properties contain these tokens.
    #[must_use]
    pub fn signature(&self) -> N {
        self.signature
    }

    pub(super) fn reborrow<'query>(&self) -> TokenView<'query, N, D, G>
    where
        'source: 'query,
    {
        TokenView {
            sources: self.sources,
            readings: self.readings,
            snapshot: self.snapshot,
            signature: self.signature,
        }
    }
}

/// Source/parse/visitor refusal, preserving original coordinate classes.
#[derive(Debug)]
pub enum TokenPipelineError<E, VE, N, D, G> {
    /// Child catalogue belongs to another root or source, before any decoding.
    Foreign {
        /// Expected original root signature.
        node: N,
    },
    /// XML/generation/current-operation failure.
    Access(AccessError<E, N>),
    /// Original Encoding selection refused through the shared binary kernel;
    /// unsupported/unknown forms are not silently replaced by another codec.
    Encoding(binary::Error<E, core::convert::Infallible, N, D, G>),
    /// Original source Reader could not be opened under both active ceilings.
    Reader {
        /// Original XML token.
        location: Location<N, D, G>,
        /// Original decoded-coordinate cause.
        cause: structured_asn1::Error,
    },
    /// Complete CMS timestamp envelope schema/inspection failure.
    Token {
        /// Original XML token.
        location: Location<N, D, G>,
        /// Unchanged decoded-coordinate CMS cause.
        cause: structured_cms::Error,
    },
    /// Source/parsed catalogue admission failed before growth.
    Resource {
        /// Actual original enclosing property/token.
        node: N,
        /// Unchanged resource refusal.
        cause: MemoryError,
    },
    /// Exact visitor failure; external visitor side effects are not rolled back.
    Visitor(VE),
}

/// Pipeline result using this XML owner's original cause and identity domain.
pub type TokenPipelineResult<T, X, VE> = Result<
    T,
    TokenPipelineError<
        <X as Xml>::Error,
        VE,
        <X as Xml>::Id,
        <X as Xml>::Document,
        <X as Xml>::Generation,
    >,
>;

/// An original property occurrence, including those with invalid field syntax.
/// The ordinal includes failed properties. Only a complete inventory can be
/// used to establish a timestamp obligation.
pub struct Property<'a, N, D, G> {
    pub(crate) root: Location<N, D, G>,
    pub(crate) node: N,
    pub(crate) role: Role,
    pub(crate) ordinal: usize,
    pub(crate) tokens: Option<&'a [N]>,
    pub(crate) namespace: &'static str,
    pub(crate) xml_token: bool,
}

/// One source occurrence before CMS parsing. Only `Encoded` owns bytes.
/// A pending source cannot assert that its original encoding matched.
///
/// ```compile_fail,E0599
/// use structured_xades::timestamp::RetainedToken;
/// fn premature(token: RetainedToken<usize, u8, u8, ()>) {
///     if let RetainedToken::Encoded(source) = token {
///         let _verdict = source.encoding_conformance();
///     }
/// }
/// ```
pub enum RetainedToken<N, D, G, E> {
    /// Original funded bytes with their parser, profile and XML location.
    Encoded(RetainedSource<N, D, G>),
    /// An XML timestamp, outside the encapsulated-token numbering.
    Xml,
    /// Unknown or unsupported encoding declaration.
    Encoding(binary::Error<E, core::convert::Infallible, N, D, G>),
    /// Owner-confirmed lexical failure while decoding this element.
    Decode(E),
}

/// One diagnostic reading, scoped to the original decoded buffer.
pub enum TokenInspection<'a, N, D, G, E> {
    /// An encoded token and its original reader and source.
    Encoded(TokenEntry<'a, 'a, N, D, G>),
    /// An XML timestamp placeholder, distinct from an encoded CMS token.
    Xml,
    /// The original decoded bytes did not form a CMS timestamp.
    Malformed {
        /// Unmodified decoded octets.
        bytes: &'a [u8],
        /// Original CMS error with decoded-source coordinates.
        cause: structured_cms::Error,
    },
    /// Unknown or unsupported encoding declaration.
    Encoding(binary::Error<E, core::convert::Infallible, N, D, G>),
    /// Owner-confirmed lexical failure while decoding this element.
    Decode(E),
}

impl<N: Copy, D: Copy, G: Copy> Property<'_, N, D, G> {
    /// Original property location.
    #[must_use]
    pub fn location(&self) -> Location<N, D, G> {
        Location {
            snapshot: self.root.snapshot,
            node: self.node,
        }
    }

    /// Original signature identity.
    #[must_use]
    pub fn signature(&self) -> N {
        self.root.node
    }

    /// Timestamp input role selected by the original property name.
    #[must_use]
    pub fn role(&self) -> Role {
        self.role
    }

    /// Position in the complete traversal, including failed properties.
    #[must_use]
    pub fn ordinal(&self) -> usize {
        self.ordinal
    }

    /// Visit every original token, including duplicates in an invalid property.
    /// The visitor gets the XML location and token ordinal before the reading.
    /// For malformed properties only, recover direct token identities from
    /// the same snapshot. No successful prefix becomes a complete pool.
    ///
    /// # Errors
    /// Access, generation, resource, reader and visitor failures terminate
    /// traversal. Classify only lexical decode errors as local in
    /// `is_malformed`. All other owner errors are terminal.
    pub fn inspect_tokens<X, VE>(
        &self,
        xml: &X,
        operation: &Reader<'_>,
        profile: TokenProfile,
        is_malformed: impl Fn(&X::Error) -> bool,
        mut visit: impl for<'a> FnMut(
            Location<N, D, G>,
            usize,
            TokenInspection<'a, N, D, G, X::Error>,
        ) -> Result<(), VE>,
    ) -> TokenPipelineResult<(), X, VE>
    where
        X: OwnedBinaryXml<Id = N, Document = D, Generation = G>,
    {
        self.visit_sources(
            xml,
            operation,
            profile,
            is_malformed,
            |location, ordinal, retained| {
                let result = match retained {
                    RetainedToken::Encoded(RetainedSource(source)) => match source
                        .read_token(operation)
                    {
                        Ok(reading) => visit(
                            location,
                            ordinal,
                            TokenInspection::Encoded(TokenEntry {
                                source: &source,
                                reading: &reading,
                            }),
                        ),
                        Err(TokenPipelineError::Token { cause, .. }) if !cause.is_terminal() => {
                            visit(
                                location,
                                ordinal,
                                TokenInspection::Malformed {
                                    bytes: source.bytes(),
                                    cause,
                                },
                            )
                        }
                        Err(cause) => return Err(cause),
                    },
                    RetainedToken::Xml => visit(location, ordinal, TokenInspection::Xml),
                    RetainedToken::Encoding(error) => {
                        visit(location, ordinal, TokenInspection::Encoding(error))
                    }
                    RetainedToken::Decode(cause) => {
                        visit(location, ordinal, TokenInspection::Decode(cause))
                    }
                };
                result.map_err(TokenPipelineError::Visitor)
            },
        )
    }

    /// Like [`Self::inspect_tokens`], but transfer each decoded source to the
    /// visitor for later [`RetainedSource::with_entry_in`]. The ordinal is local
    /// to this property. Count all non-XML outcomes across properties for
    /// [`TokenEntry::inspect_material_in`], even if a source cannot be read.
    ///
    /// # Errors
    /// Classify only lexical decode failures as local. Propagate access,
    /// generation, resource and visitor failures before using collected data.
    pub fn retain_tokens<X, VE>(
        &self,
        xml: &X,
        operation: &Reader<'_>,
        profile: TokenProfile,
        is_malformed: impl Fn(&X::Error) -> bool,
        mut visit: impl FnMut(
            Location<N, D, G>,
            usize,
            RetainedToken<N, D, G, X::Error>,
        ) -> Result<(), VE>,
    ) -> TokenPipelineResult<(), X, VE>
    where
        X: OwnedBinaryXml<Id = N, Document = D, Generation = G>,
    {
        self.visit_sources(
            xml,
            operation,
            profile,
            is_malformed,
            |location, ordinal, retained| {
                visit(location, ordinal, retained).map_err(TokenPipelineError::Visitor)
            },
        )
    }

    fn visit_sources<X, VE>(
        &self,
        xml: &X,
        operation: &Reader<'_>,
        profile: TokenProfile,
        is_malformed: impl Fn(&X::Error) -> bool,
        mut visit: impl FnMut(
            Location<N, D, G>,
            usize,
            RetainedToken<N, D, G, X::Error>,
        ) -> TokenPipelineResult<(), X, VE>,
    ) -> TokenPipelineResult<(), X, VE>
    where
        X: OwnedBinaryXml<Id = N, Document = D, Generation = G>,
    {
        let execution = operation.execution();
        let access = Access::new(xml, self.root.snapshot, &execution);
        admit(&access, self.node)?;
        let mut inspect = |node: N, ordinal: usize, xml_token: bool| {
            admit(&access, node)?;
            let location = Location {
                snapshot: self.root.snapshot,
                node,
            };
            if xml_token {
                visit(location, ordinal, RetainedToken::Xml)?;
                return admit(&access, node);
            }
            let source = match read_source::<X, _, VE>(
                xml, &access, operation, profile, self, location, ordinal,
            ) {
                Ok(source) => source,
                Err(TokenPipelineError::Encoding(
                    error @ (binary::Error::UnknownEncoding { .. }
                    | binary::Error::UnsupportedEncoding { .. }),
                )) => {
                    visit(location, ordinal, RetainedToken::Encoding(error))?;
                    return admit(&access, node);
                }
                Err(TokenPipelineError::Access(AccessError::Xml(cause)))
                    if is_malformed(&cause) =>
                {
                    // A failed owner callback bypasses the post-success
                    // snapshot check. Never expose a stale local reading.
                    admit(&access, node)?;
                    visit(location, ordinal, RetainedToken::Decode(cause))?;
                    return admit(&access, node);
                }
                Err(cause) => return Err(cause),
            };
            visit(
                location,
                ordinal,
                RetainedToken::Encoded(RetainedSource(source)),
            )?;
            admit(&access, node)
        };
        if let Some(tokens) = self.tokens {
            for (ordinal, &node) in tokens.iter().enumerate() {
                inspect(node, ordinal, self.xml_token)?;
            }
        } else {
            let mut ordinal = 0;
            let mut child = access
                .first_child(self.node)
                .map_err(TokenPipelineError::Access)?;
            while let Some(node) = child {
                let encoded = access
                    .has_name(
                        node,
                        Name {
                            namespace: self.namespace,
                            local: "EncapsulatedTimeStamp",
                        },
                    )
                    .map_err(TokenPipelineError::Access)?;
                if encoded
                    || (self.namespace != crate::container::XADES
                        && access
                            .has_name(
                                node,
                                Name {
                                    namespace: self.namespace,
                                    local: "XMLTimeStamp",
                                },
                            )
                            .map_err(TokenPipelineError::Access)?)
                {
                    inspect(node, ordinal, !encoded)?;
                    ordinal += 1;
                }
                child = access
                    .next_sibling(self.node, node)
                    .map_err(TokenPipelineError::Access)?;
            }
        }
        admit(&access, self.node)
    }
}

/// Retains each actual token once, freezes ownership, then parses through the
/// same CMS Token kernel used by standalone checks. A scoped visitor may inspect
/// all carried certificate/status sources and perform common complete checks
/// without retaining temporary XML/binary borrows. CMS mode additionally probes
/// DER declarations through the same strict CMS kernel, under both ceilings;
/// its temporary catalogue drops before the actual BER model is retained.
/// Original decoded bytes are owned once; no XML or signed bytes are rewritten.
/// No provider, source acquisition, TSA selection, trust or B level is implied.
///
/// ```compile_fail
/// use structured_asn1::Reader;
/// use structured_cms::timestamp::Token;
/// use structured_xades::{binary::OwnedBinaryXml,prepare::Prepared,timestamp};
/// fn escape<'a,X:OwnedBinaryXml>(xml:&X,prepared:&Prepared<X>,operation:&Reader<'_>)
///   -> timestamp::TokenPipelineResult<&'a Token<'a>,X,()> {
///   timestamp::with_tokens(xml,prepared,operation,timestamp::TokenProfile::Cms,|_,view|Ok(view.readings()[0].token()))
/// }
/// ```
pub fn with_tokens<X: OwnedBinaryXml, R, VE>(
    xml: &X,
    prepared: &Prepared<X>,
    operation: &Reader<'_>,
    profile: TokenProfile,
    visitor: impl for<'source> FnOnce(
        &Reader<'source>,
        TokenView<'source, X::Id, X::Document, X::Generation>,
    ) -> Result<R, VE>,
) -> TokenPipelineResult<R, X, VE> {
    let layout = prepared.bound().containers();
    with_inputs(
        xml,
        Location {
            snapshot: layout.snapshot(),
            node: layout.signature(),
        },
        prepared.timestamps(),
        None,
        operation,
        profile,
        visitor,
    )
}

/// Decode and parse the original root timestamps in one frozen pool.
/// The returned property and token ordinals match [`crate::extended::Properties::timestamps`].
/// Each entry can be used for TSA selection, carried material and checking
/// that original timestamp with [`super::Check::check_actor_from`].
pub fn with_extended_tokens<X: OwnedBinaryXml, R, VE>(
    xml: &X,
    properties: &crate::extended::Properties<X>,
    operation: &Reader<'_>,
    profile: TokenProfile,
    visitor: impl for<'source> FnOnce(
        &Reader<'source>,
        TokenView<'source, X::Id, X::Document, X::Generation>,
    ) -> Result<R, VE>,
) -> TokenPipelineResult<R, X, VE> {
    with_inputs(
        xml,
        Location {
            snapshot: properties.snapshot(),
            node: properties.signature(),
        },
        properties.timestamps(),
        None,
        operation,
        profile,
        visitor,
    )
}

/// Freeze root AND every nested counter's timestamp tokens in one pool.
/// The complete child census is source-bound before any binary decoding; the
/// visitor sees one source/reading pool, with each token's actual owning signature.
/// No token is omitted because it lacks positive evidence or usable TSA material.
///
/// ```compile_fail
/// use structured_asn1::Reader;
/// use structured_xades::{binary::OwnedBinaryXml, prepare::Prepared, timestamp};
/// fn escape<'a,X:OwnedBinaryXml>(xml:&X, prepared:&Prepared<X>, operation:&Reader<'_>,
///     counters:&timestamp::CounterTimestamps<X::Id,X::Document,X::Generation>)
///     -> timestamp::TokenPipelineResult<&'a [u8],X,()> {
///     timestamp::with_counter_tokens(xml,prepared,counters,operation,timestamp::TokenProfile::Cms,|_,view|Ok(view.sources()[0].bytes()))
/// }
/// ```
pub fn with_counter_tokens<X: OwnedBinaryXml, R, VE>(
    xml: &X,
    prepared: &Prepared<X>,
    counters: &super::CounterTimestamps<X::Id, X::Document, X::Generation>,
    operation: &Reader<'_>,
    profile: TokenProfile,
    visitor: impl for<'source> FnOnce(
        &Reader<'source>,
        TokenView<'source, X::Id, X::Document, X::Generation>,
    ) -> Result<R, VE>,
) -> TokenPipelineResult<R, X, VE> {
    let layout = prepared.bound().containers();
    with_inputs(
        xml,
        Location {
            snapshot: layout.snapshot(),
            node: layout.signature(),
        },
        prepared.timestamps(),
        Some(counters),
        operation,
        profile,
        visitor,
    )
}

impl<N: Copy, D: Copy, G: Copy> TokenEntry<'_, '_, N, D, G> {
    pub(super) fn reader_in<'query>(
        &'query self,
        operation: &Reader<'query>,
    ) -> structured_asn1::Result<Reader<'query>> {
        self.source
            .source
            .reader_in(operation, self.source.encoding)
    }
}

fn with_inputs<X: OwnedBinaryXml, R, VE>(
    xml: &X,
    root: Location<X::Id, X::Document, X::Generation>,
    stamps: &[super::Timestamp<X>],
    counters: Option<&super::CounterTimestamps<X::Id, X::Document, X::Generation>>,
    operation: &Reader<'_>,
    profile: TokenProfile,
    visitor: impl for<'source> FnOnce(
        &Reader<'source>,
        TokenView<'source, X::Id, X::Document, X::Generation>,
    ) -> Result<R, VE>,
) -> TokenPipelineResult<R, X, VE> {
    let execution = operation.execution();
    let access = Access::new(xml, root.snapshot, &execution);
    admit(&access, root.node)?;
    if let Some(counters) = counters
        && (counters.snapshot != root.snapshot
            || !access
                .equal_id(counters.signature, root.node)
                .map_err(|cause| TokenPipelineError::Resource {
                    node: root.node,
                    cause,
                })?)
    {
        return Err(TokenPipelineError::Foreign { node: root.node });
    }
    let children = counters
        .into_iter()
        .flat_map(|counters| counters.entries.iter().map(super::CounterStamp::stamp));
    let groups = stamps.iter().chain(children).map(|stamp| TokenGroup {
        signature: stamp.signature,
        property: stamp.node(),
        role: stamp.role(),
        tokens: stamp.tokens(),
    });
    with_groups(xml, root, groups, operation, profile, visitor)
}

#[derive(Clone, Copy)]
pub(crate) struct TokenGroup<'a, N> {
    pub(crate) signature: N,
    pub(crate) property: N,
    pub(crate) role: Role,
    pub(crate) tokens: &'a [N],
}

pub(crate) fn with_groups<'group, X: OwnedBinaryXml, R, VE>(
    xml: &X,
    root: Location<X::Id, X::Document, X::Generation>,
    groups: impl Iterator<Item = TokenGroup<'group, X::Id>>,
    operation: &Reader<'_>,
    profile: TokenProfile,
    visitor: impl for<'source> FnOnce(
        &Reader<'source>,
        TokenView<'source, X::Id, X::Document, X::Generation>,
    ) -> Result<R, VE>,
) -> TokenPipelineResult<R, X, VE>
where
    X::Id: 'group,
{
    let execution = operation.execution();
    let access = Access::new(xml, root.snapshot, &execution);
    let mut sources = execution.vector();
    let mut timestamps = groups.enumerate();
    loop {
        admit(&access, root.node)?;
        let Some((stamp, timestamp)) = timestamps.next() else {
            break;
        };
        for (ordinal, &node) in timestamp.tokens.iter().enumerate() {
            admit(&access, timestamp.property)?;
            let location = Location {
                snapshot: root.snapshot,
                node,
            };
            let property = Property {
                root: Location {
                    node: timestamp.signature,
                    snapshot: root.snapshot,
                },
                node: timestamp.property,
                role: timestamp.role,
                ordinal: stamp,
                tokens: Some(timestamp.tokens),
                namespace: crate::container::XADES,
                xml_token: false,
            };
            let source = read_source(
                xml, &access, operation, profile, &property, location, ordinal,
            )?;
            sources
                .try_push(source)
                .map_err(|cause| TokenPipelineError::Resource { node, cause })?;
        }
    }
    let mut readings = execution.vector();
    for index in 0..sources.len() {
        admit(&access, root.node)?;
        let source = &sources[index];
        readings
            .try_push(source.read_token(operation)?)
            .map_err(|cause| TokenPipelineError::Resource {
                node: source.location.node,
                cause,
            })?;
    }
    admit(&access, root.node)?;
    let result = visitor(
        operation,
        TokenView {
            sources: &sources,
            readings: &readings,
            snapshot: root.snapshot,
            signature: root.node,
        },
    )
    .map_err(TokenPipelineError::Visitor)?;
    admit(&access, root.node)?;
    Ok(result)
}

type SourceFor<X> = TokenSource<<X as Xml>::Id, <X as Xml>::Document, <X as Xml>::Generation>;

fn read_source<X: OwnedBinaryXml, W: Work, VE>(
    xml: &X,
    access: &Access<'_, X, W>,
    operation: &Reader<'_>,
    profile: TokenProfile,
    property: &Property<'_, X::Id, X::Document, X::Generation>,
    location: Location<X::Id, X::Document, X::Generation>,
    ordinal: usize,
) -> TokenPipelineResult<SourceFor<X>, X, VE> {
    let (declaration, encoding) = select_encoding(profile, access, location)?;
    let source = binary::owned_source(xml, location, operation)
        .map_err(TokenPipelineError::Access)?
        .value;
    let conformance = declaration_conformance::<X, VE>(
        profile,
        declaration.encoding(),
        &source,
        operation,
        location,
    )?;
    Ok(TokenSource {
        signature: property.root.node,
        property: property.node,
        role: property.role,
        stamp: property.ordinal,
        ordinal,
        location,
        encoding,
        declaration,
        conformance,
        source,
    })
}

fn select_encoding<X: Xml, W: Work, VE>(
    profile: TokenProfile,
    access: &Access<'_, X, W>,
    location: Location<X::Id, X::Document, X::Generation>,
) -> TokenPipelineResult<(EncodingDeclaration, Encoding), X, VE> {
    let declaration = binary::pki_encoding(access, location.node)
        .map_err(|cause| TokenPipelineError::Encoding(binary::Error::Access { location, cause }))?
        .ok_or(TokenPipelineError::Encoding(
            binary::Error::UnknownEncoding { location },
        ))?;
    let encoding = match (profile, declaration.encoding()) {
        (TokenProfile::Cms, PkiEncoding::Der | PkiEncoding::Ber | PkiEncoding::Cer)
        | (TokenProfile::Etsi, PkiEncoding::Ber) => Encoding::Ber,
        (TokenProfile::Etsi, PkiEncoding::Der) => Encoding::Der,
        (_, encoding) => {
            return Err(TokenPipelineError::Encoding(
                binary::Error::UnsupportedEncoding { location, encoding },
            ));
        }
    };
    Ok((declaration, encoding))
}

fn declaration_conformance<X: Xml, VE>(
    profile: TokenProfile,
    declared: PkiEncoding,
    source: &OwnedDecoded,
    operation: &Reader<'_>,
    location: Location<X::Id, X::Document, X::Generation>,
) -> TokenPipelineResult<EncodingConformance, X, VE> {
    if profile == TokenProfile::Cms && declared == PkiEncoding::Der {
        // RFC5652 §§1/5.3 allows BER envelopes with DER signedAttrs.
        // Reuse the strict schema reader, including IMPLICIT SET order,
        // rather than guessing conformance from BER framing success.
        // https://www.rfc-editor.org/rfc/rfc5652#section-5.3
        let mut strict = source
            .reader_in(operation, Encoding::Der)
            .map_err(|cause| TokenPipelineError::Reader { location, cause })?;
        match Token::read_from(&mut strict) {
            Ok(_) => Ok(EncodingConformance::Matches),
            Err(cause) if cause.is_terminal() => Err(TokenPipelineError::Token { location, cause }),
            Err(cause) => Ok(EncodingConformance::Mismatch(cause)),
        }
    } else if declared == PkiEncoding::Cer {
        Ok(EncodingConformance::Unchecked(declared))
    } else {
        // Only exposed through a successfully parsed token.
        Ok(EncodingConformance::Matches)
    }
}

fn admit<X: Xml, W: Work, VE>(
    access: &Access<'_, X, W>,
    node: X::Id,
) -> TokenPipelineResult<(), X, VE> {
    access
        .query(node, |_, _, work| Ok(work.charge_work(1)))
        .map_err(TokenPipelineError::Access)?
        .map_err(|cause| TokenPipelineError::Resource { node, cause })
}
