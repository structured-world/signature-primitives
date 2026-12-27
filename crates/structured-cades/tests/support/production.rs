//! Independent, deterministic P-256 fixtures for production checks and benchmarks.
use crate::{
    crl_fixture,
    support::{self, certificate, message, signer, tlv},
};
use p256::ecdsa::SigningKey;
use structured_asn1::Parser;
use structured_cms::{
    oid,
    timestamp::{Request, Response},
};
use structured_pkix::Certificate;
pub struct Keys {
    pub root: Vec<u8>,
    pub leaf: Vec<u8>,
    tsa: Vec<u8>,
    pub key: SigningKey,
    tsa_key: SigningKey,
    pub crl: Vec<u8>,
}

impl Keys {
    pub fn new() -> Self {
        let root_key = SigningKey::from_slice(&[1; 32]).unwrap();
        let key = SigningKey::from_slice(&[2; 32]).unwrap();
        let tsa_key = SigningKey::from_slice(&[3; 32]).unwrap();
        Self {
            root: certificate("Root", "Root", &root_key, &root_key, false),
            leaf: certificate("Leaf", "Root", &key, &root_key, false),
            tsa: certificate("TSA", "Root", &tsa_key, &root_key, true),
            crl: crl_fixture::crl(&root_key),
            key,
            tsa_key,
        }
    }

    pub fn issue(&self, request: &[u8], wrong_hash: bool, wrong_nonce: bool) -> Vec<u8> {
        let parser = Parser::der(support::memory());
        let mut reader = parser.read(request, 0).unwrap();
        let element = reader.next_element().unwrap().unwrap();
        let request = Request::read(&reader, &element).unwrap();
        assert!(request.cert_req());
        let mut hash = request.imprint().hashed().as_one().unwrap().to_vec();
        let mut nonce = request.nonce().unwrap().as_bytes().to_vec();
        if wrong_hash {
            hash[0] ^= 1;
        }
        if wrong_nonce {
            nonce[0] ^= 1;
        }
        let imprint = tlv(
            48,
            &[tlv(48, &tlv(6, oid::SHA256.as_bytes())), tlv(4, &hash)].concat(),
        );
        let info = tlv(
            48,
            &[
                vec![2, 1, 1],
                tlv(6, &[42, 3]),
                imprint,
                vec![2, 1, 9],
                tlv(24, b"20260101000100Z"),
                tlv(2, &nonce),
            ]
            .concat(),
        );
        let proof = signer(
            Some(oid::TST_INFO.as_bytes()),
            &info,
            &self.tsa,
            &self.tsa_key,
            &[],
            &[],
        );
        let token = message(
            oid::TST_INFO.as_bytes(),
            Some(&info),
            &[self.root.clone(), self.tsa.clone()],
            &[],
            &[proof],
        );
        tlv(48, &[tlv(48, &[2, 1, 0]), token].concat())
    }

    pub fn tsa_certificate<'a>(&self, response: &'a Response<'a>) -> &'a Certificate<'a> {
        response
            .token()
            .unwrap()
            .message()
            .certificates()
            .iter()
            .find(|c| c.as_bytes() == self.tsa)
            .unwrap()
    }
}
