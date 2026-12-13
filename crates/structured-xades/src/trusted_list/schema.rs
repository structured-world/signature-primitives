//! Expanded names and projected content model of TS 119 612 V2.4.1 Annex C.
//! <https://www.etsi.org/deliver/etsi_ts/119600_119699/119612/02.04.01_60/ts_119612v020401p.pdf>

use super::{Attribute, Name};

const TSL: &str = "http://uri.etsi.org/02231/v2#";
const SIE: &str = "http://uri.etsi.org/TrstSvc/SvcInfoExt/eSigDir-1999-93-EC-TrustedList/#";
const ADD: &str = "http://uri.etsi.org/02231/v2/additionaltypes#";
const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const XADES: &str = "http://uri.etsi.org/01903/v1.3.2#";
const XML: &str = "http://www.w3.org/XML/1998/namespace";

macro_rules! vocabulary {
    ($($element:ident = $namespace:ident : $local:literal),+ $(,)?) => {
        /// Recognised element in the projected trusted-list vocabulary.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum Element {
            $(#[doc = concat!("The `", $local, "` element.")]
            $element,)+
        }

        impl Element {
            /// The original expanded name, independent of prefix spelling.
            #[must_use]
            pub const fn name(self) -> Name<'static> {
                match self {
                    $(Self::$element => Name { namespace: $namespace, local: $local },)+
                }
            }
        }
    };
}

vocabulary! {
    TrustServiceStatusList = TSL: "TrustServiceStatusList",
    SchemeInformation = TSL: "SchemeInformation",
    Version = TSL: "TSLVersionIdentifier",
    SequenceNumber = TSL: "TSLSequenceNumber",
    ListType = TSL: "TSLType",
    SchemeOperatorName = TSL: "SchemeOperatorName",
    SchemeOperatorAddress = TSL: "SchemeOperatorAddress",
    SchemeName = TSL: "SchemeName",
    SchemeInformationUri = TSL: "SchemeInformationURI",
    StatusDeterminationApproach = TSL: "StatusDeterminationApproach",
    SchemeTypeCommunityRules = TSL: "SchemeTypeCommunityRules",
    SchemeTerritory = TSL: "SchemeTerritory",
    PolicyOrLegalNotice = TSL: "PolicyOrLegalNotice",
    TslPolicy = TSL: "TSLPolicy",
    TslLegalNotice = TSL: "TSLLegalNotice",
    HistoricalInformationPeriod = TSL: "HistoricalInformationPeriod",
    PointersToOtherTsl = TSL: "PointersToOtherTSL",
    OtherTslPointer = TSL: "OtherTSLPointer",
    TslLocation = TSL: "TSLLocation",
    AdditionalInformation = TSL: "AdditionalInformation",
    TextualInformation = TSL: "TextualInformation",
    OtherInformation = TSL: "OtherInformation",
    ListIssueDateTime = TSL: "ListIssueDateTime",
    NextUpdate = TSL: "NextUpdate",
    DateTime = TSL: "dateTime",
    DistributionPoints = TSL: "DistributionPoints",
    SchemeExtensions = TSL: "SchemeExtensions",
    TrustServiceProviderList = TSL: "TrustServiceProviderList",
    TrustServiceProvider = TSL: "TrustServiceProvider",
    ProviderInformation = TSL: "TSPInformation",
    ProviderName = TSL: "TSPName",
    ProviderTradeName = TSL: "TSPTradeName",
    ProviderAddress = TSL: "TSPAddress",
    ProviderInformationUri = TSL: "TSPInformationURI",
    ProviderInformationExtensions = TSL: "TSPInformationExtensions",
    Services = TSL: "TSPServices",
    Service = TSL: "TSPService",
    ServiceInformation = TSL: "ServiceInformation",
    ServiceTypeIdentifier = TSL: "ServiceTypeIdentifier",
    ServiceName = TSL: "ServiceName",
    ServiceDigitalIdentities = TSL: "ServiceDigitalIdentities",
    ServiceDigitalIdentity = TSL: "ServiceDigitalIdentity",
    DigitalId = TSL: "DigitalId",
    X509Certificate = TSL: "X509Certificate",
    X509SubjectName = TSL: "X509SubjectName",
    X509Ski = TSL: "X509SKI",
    KeyValue = DS: "KeyValue",
    OtherIdentity = TSL: "Other",
    ServiceStatus = TSL: "ServiceStatus",
    StatusStartingTime = TSL: "StatusStartingTime",
    SchemeServiceDefinitionUri = TSL: "SchemeServiceDefinitionURI",
    ServiceSupplyPoints = TSL: "ServiceSupplyPoints",
    ServiceSupplyPoint = TSL: "ServiceSupplyPoint",
    ProviderServiceDefinitionUri = TSL: "TSPServiceDefinitionURI",
    ServiceInformationExtensions = TSL: "ServiceInformationExtensions",
    ServiceHistory = TSL: "ServiceHistory",
    ServiceHistoryInstance = TSL: "ServiceHistoryInstance",
    PostalAddresses = TSL: "PostalAddresses",
    PostalAddress = TSL: "PostalAddress",
    StreetAddress = TSL: "StreetAddress",
    Locality = TSL: "Locality",
    StateOrProvince = TSL: "StateOrProvince",
    PostalCode = TSL: "PostalCode",
    CountryName = TSL: "CountryName",
    ElectronicAddress = TSL: "ElectronicAddress",
    Name = TSL: "Name",
    Uri = TSL: "URI",
    Extension = TSL: "Extension",
    AdditionalServiceInformation = TSL: "AdditionalServiceInformation",
    InformationValue = TSL: "InformationValue",
    ExpiredCertsRevocationInfo = TSL: "ExpiredCertsRevocationInfo",
    TakenOverBy = ADD: "TakenOverBy",
    TakeoverUri = ADD: "URI",
    TakeoverProviderName = ADD: "TSPName",
    OtherQualifier = ADD: "OtherQualifier",
    Qualifications = SIE: "Qualifications",
    QualificationElement = SIE: "QualificationElement",
    Qualifiers = SIE: "Qualifiers",
    Qualifier = SIE: "Qualifier",
    CriteriaList = SIE: "CriteriaList",
    KeyUsage = SIE: "KeyUsage",
    KeyUsageBit = SIE: "KeyUsageBit",
    PolicySet = SIE: "PolicySet",
    PolicyIdentifier = SIE: "PolicyIdentifier",
    CriteriaDescription = SIE: "Description",
    OtherCriteriaList = SIE: "otherCriteriaList",
    ExtendedKeyUsage = ADD: "ExtendedKeyUsage",
    KeyPurposeId = ADD: "KeyPurposeId",
    CertSubjectDnAttribute = ADD: "CertSubjectDNAttribute",
    AttributeOid = ADD: "AttributeOID",
    Identifier = XADES: "Identifier",
    IdentifierDescription = XADES: "Description",
    DocumentationReferences = XADES: "DocumentationReferences",
    DocumentationReference = XADES: "DocumentationReference",
    Signature = DS: "Signature",
}

pub(super) const EXTENSIONS: &[Element] = &[
    Element::Qualifications,
    Element::AdditionalServiceInformation,
    Element::TakenOverBy,
    Element::ExpiredCertsRevocationInfo,
];

#[derive(Clone, Copy)]
pub(super) struct Field {
    pub element: Element,
    pub min: usize,
    pub max: usize,
}

const fn one(element: Element) -> Field {
    Field {
        element,
        min: 1,
        max: 1,
    }
}

const fn optional(element: Element) -> Field {
    Field {
        element,
        min: 0,
        max: 1,
    }
}

const fn many(element: Element, min: usize) -> Field {
    Field {
        element,
        min,
        max: usize::MAX,
    }
}

pub(super) enum Shape {
    Text,
    Opaque,
    Extension,
    Sequence(&'static [Field]),
    Choice(&'static [Element], usize, usize),
    RepeatedChoiceArm(&'static [Element]),
}

// Each arm is one Annex C content model. Local name collisions in different
// namespaces remain distinct, including the additional-types takeover fields.
#[expect(
    clippy::too_many_lines,
    reason = "Annex C content models stay together"
)]
pub(super) const fn shape(element: Element) -> Shape {
    use Shape::{Choice, Sequence, Text};
    match element {
        Element::TrustServiceStatusList => Sequence(
            const {
                &[
                    one(Element::SchemeInformation),
                    optional(Element::TrustServiceProviderList),
                    optional(Element::Signature),
                ]
            },
        ),
        Element::SchemeInformation => Sequence(
            const {
                &[
                    one(Element::Version),
                    one(Element::SequenceNumber),
                    one(Element::ListType),
                    one(Element::SchemeOperatorName),
                    one(Element::SchemeOperatorAddress),
                    one(Element::SchemeName),
                    one(Element::SchemeInformationUri),
                    one(Element::StatusDeterminationApproach),
                    optional(Element::SchemeTypeCommunityRules),
                    optional(Element::SchemeTerritory),
                    optional(Element::PolicyOrLegalNotice),
                    one(Element::HistoricalInformationPeriod),
                    optional(Element::PointersToOtherTsl),
                    one(Element::ListIssueDateTime),
                    one(Element::NextUpdate),
                    optional(Element::DistributionPoints),
                    optional(Element::SchemeExtensions),
                ]
            },
        ),
        Element::PolicyOrLegalNotice => {
            Shape::RepeatedChoiceArm(&[Element::TslPolicy, Element::TslLegalNotice])
        }
        Element::PointersToOtherTsl => Sequence(const { &[many(Element::OtherTslPointer, 1)] }),
        Element::OtherTslPointer => Sequence(
            const {
                &[
                    optional(Element::ServiceDigitalIdentities),
                    one(Element::TslLocation),
                    optional(Element::AdditionalInformation),
                ]
            },
        ),
        Element::AdditionalInformation => Choice(
            &[Element::TextualInformation, Element::OtherInformation],
            1,
            usize::MAX,
        ),
        Element::NextUpdate => Sequence(const { &[optional(Element::DateTime)] }),
        Element::TrustServiceProviderList => {
            Sequence(const { &[many(Element::TrustServiceProvider, 1)] })
        }
        Element::TrustServiceProvider => {
            Sequence(const { &[one(Element::ProviderInformation), one(Element::Services)] })
        }
        Element::ProviderInformation => Sequence(
            const {
                &[
                    one(Element::ProviderName),
                    optional(Element::ProviderTradeName),
                    one(Element::ProviderAddress),
                    one(Element::ProviderInformationUri),
                    optional(Element::ProviderInformationExtensions),
                ]
            },
        ),
        Element::Services => Sequence(const { &[many(Element::Service, 1)] }),
        Element::Service => Sequence(
            const {
                &[
                    one(Element::ServiceInformation),
                    optional(Element::ServiceHistory),
                ]
            },
        ),
        Element::ServiceInformation => Sequence(
            const {
                &[
                    one(Element::ServiceTypeIdentifier),
                    one(Element::ServiceName),
                    one(Element::ServiceDigitalIdentity),
                    one(Element::ServiceStatus),
                    one(Element::StatusStartingTime),
                    optional(Element::SchemeServiceDefinitionUri),
                    optional(Element::ServiceSupplyPoints),
                    optional(Element::ProviderServiceDefinitionUri),
                    optional(Element::ServiceInformationExtensions),
                ]
            },
        ),
        Element::ServiceHistory => Sequence(const { &[many(Element::ServiceHistoryInstance, 0)] }),
        Element::ServiceHistoryInstance => Sequence(
            const {
                &[
                    one(Element::ServiceTypeIdentifier),
                    one(Element::ServiceName),
                    one(Element::ServiceDigitalIdentity),
                    one(Element::ServiceStatus),
                    one(Element::StatusStartingTime),
                    optional(Element::ServiceInformationExtensions),
                ]
            },
        ),
        Element::ServiceDigitalIdentities => {
            Sequence(const { &[many(Element::ServiceDigitalIdentity, 1)] })
        }
        Element::ServiceDigitalIdentity => Sequence(const { &[many(Element::DigitalId, 0)] }),
        Element::DigitalId => Choice(
            &[
                Element::X509Certificate,
                Element::X509SubjectName,
                Element::KeyValue,
                Element::X509Ski,
                Element::OtherIdentity,
            ],
            0,
            1,
        ),
        Element::ServiceSupplyPoints => Sequence(const { &[many(Element::ServiceSupplyPoint, 1)] }),
        Element::SchemeOperatorAddress | Element::ProviderAddress => Sequence(
            const {
                &[
                    one(Element::PostalAddresses),
                    one(Element::ElectronicAddress),
                ]
            },
        ),
        Element::PostalAddresses => Sequence(const { &[many(Element::PostalAddress, 1)] }),
        Element::PostalAddress => Sequence(
            const {
                &[
                    one(Element::StreetAddress),
                    one(Element::Locality),
                    optional(Element::StateOrProvince),
                    optional(Element::PostalCode),
                    one(Element::CountryName),
                ]
            },
        ),
        Element::SchemeOperatorName
        | Element::SchemeName
        | Element::ProviderName
        | Element::ProviderTradeName
        | Element::ServiceName
        | Element::TakeoverProviderName => Sequence(const { &[many(Element::Name, 1)] }),
        Element::ElectronicAddress
        | Element::SchemeInformationUri
        | Element::SchemeTypeCommunityRules
        | Element::ProviderInformationUri
        | Element::SchemeServiceDefinitionUri
        | Element::ProviderServiceDefinitionUri
        | Element::DistributionPoints => Sequence(const { &[many(Element::Uri, 1)] }),
        Element::SchemeExtensions
        | Element::ProviderInformationExtensions
        | Element::ServiceInformationExtensions => {
            Sequence(const { &[many(Element::Extension, 1)] })
        }
        Element::Extension | Element::OtherCriteriaList => Shape::Extension,
        Element::AdditionalServiceInformation => Sequence(
            const {
                &[
                    one(Element::Uri),
                    optional(Element::InformationValue),
                    optional(Element::OtherInformation),
                ]
            },
        ),
        Element::TakenOverBy => Sequence(
            const {
                &[
                    one(Element::TakeoverUri),
                    one(Element::TakeoverProviderName),
                    one(Element::SchemeOperatorName),
                    one(Element::SchemeTerritory),
                    many(Element::OtherQualifier, 0),
                ]
            },
        ),
        Element::Qualifications => Sequence(const { &[many(Element::QualificationElement, 1)] }),
        Element::QualificationElement => {
            Sequence(const { &[one(Element::Qualifiers), one(Element::CriteriaList)] })
        }
        Element::Qualifiers => Sequence(const { &[many(Element::Qualifier, 1)] }),
        Element::CriteriaList => Sequence(
            const {
                &[
                    many(Element::KeyUsage, 0),
                    many(Element::PolicySet, 0),
                    many(Element::CriteriaList, 0),
                    optional(Element::CriteriaDescription),
                    optional(Element::OtherCriteriaList),
                ]
            },
        ),
        Element::KeyUsage => Sequence(
            const {
                &[Field {
                    element: Element::KeyUsageBit,
                    min: 1,
                    max: 9,
                }]
            },
        ),
        Element::PolicySet => Sequence(const { &[many(Element::PolicyIdentifier, 1)] }),
        Element::ExtendedKeyUsage => Sequence(const { &[many(Element::KeyPurposeId, 1)] }),
        Element::CertSubjectDnAttribute => Sequence(const { &[many(Element::AttributeOid, 1)] }),
        Element::PolicyIdentifier | Element::KeyPurposeId | Element::AttributeOid => Sequence(
            const {
                &[
                    one(Element::Identifier),
                    optional(Element::IdentifierDescription),
                    optional(Element::DocumentationReferences),
                ]
            },
        ),
        Element::DocumentationReferences => {
            Sequence(const { &[many(Element::DocumentationReference, 1)] })
        }
        Element::OtherIdentity
        | Element::OtherInformation
        | Element::OtherQualifier
        | Element::KeyValue
        | Element::Signature => Shape::Opaque,
        Element::Version
        | Element::SequenceNumber
        | Element::ListType
        | Element::StatusDeterminationApproach
        | Element::SchemeTerritory
        | Element::TslPolicy
        | Element::TslLegalNotice
        | Element::HistoricalInformationPeriod
        | Element::TslLocation
        | Element::TextualInformation
        | Element::ListIssueDateTime
        | Element::DateTime
        | Element::ServiceTypeIdentifier
        | Element::X509Certificate
        | Element::X509SubjectName
        | Element::X509Ski
        | Element::ServiceStatus
        | Element::StatusStartingTime
        | Element::ServiceSupplyPoint
        | Element::StreetAddress
        | Element::Locality
        | Element::StateOrProvince
        | Element::PostalCode
        | Element::CountryName
        | Element::Name
        | Element::Uri
        | Element::InformationValue
        | Element::ExpiredCertsRevocationInfo
        | Element::TakeoverUri
        | Element::Qualifier
        | Element::KeyUsageBit
        | Element::CriteriaDescription
        | Element::Identifier
        | Element::IdentifierDescription
        | Element::DocumentationReference => Text,
    }
}

pub(super) const OTHER_CRITERIA: &[Element] =
    &[Element::ExtendedKeyUsage, Element::CertSubjectDnAttribute];

type AttributeRule = (Attribute, Name<'static>, bool);

const fn attr(
    attribute: Attribute,
    namespace: &'static str,
    local: &'static str,
    required: bool,
) -> AttributeRule {
    (attribute, Name { namespace, local }, required)
}

pub(super) fn attributes(element: Element, parent: Option<Element>) -> &'static [AttributeRule] {
    match element {
        Element::TrustServiceStatusList => {
            const {
                &[
                    attr(Attribute::Tag, "", "TSLTag", true),
                    attr(Attribute::Id, "", "Id", false),
                ]
            }
        }
        Element::Extension => const { &[attr(Attribute::Critical, "", "Critical", true)] },
        Element::Name
        | Element::PostalAddress
        | Element::TslPolicy
        | Element::TslLegalNotice
        | Element::TextualInformation
        | Element::TakeoverUri => const { &[attr(Attribute::Language, XML, "lang", true)] },
        Element::Uri if parent != Some(Element::DistributionPoints) => {
            const { &[attr(Attribute::Language, XML, "lang", true)] }
        }
        Element::ServiceSupplyPoint => {
            const { &[attr(Attribute::SupplyPointType, "", "type", false)] }
        }
        // §5.5.9.2.2 specifies the assertion on every CriteriaList, even though
        // the Annex C attribute declaration omits an explicit use="required".
        Element::CriteriaList => const { &[attr(Attribute::Assertion, "", "assert", true)] },
        Element::Qualifier => const { &[attr(Attribute::QualifierUri, "", "uri", true)] },
        Element::KeyUsageBit => const { &[attr(Attribute::KeyUsageName, "", "name", true)] },
        Element::Identifier => {
            const { &[attr(Attribute::IdentifierQualifier, "", "Qualifier", false)] }
        }
        _ => &[],
    }
}
