import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;

import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.enumerations.JWSSerializationType;
import eu.europa.esig.dss.enumerations.SigDMechanism;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.enumerations.ValidationDataEncapsulationStrategy;
import eu.europa.esig.dss.jades.JAdESSignatureParameters;
import eu.europa.esig.dss.jades.signature.JAdESService;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.spi.x509.revocation.crl.ExternalResourcesCRLSource;
import eu.europa.esig.dss.spi.x509.tsp.KeyEntityTSPSource;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** Offline independent DSS oracle. Generated private keys are test fixtures. */
public final class JadesOracle {
    private static final long SIGNING = 1_755_000_000L;
    private static final char[] PASSWORD = "jades-test-only".toCharArray();

    public static void main(String[] args) throws Exception {
        var dir = Path.of(args[1]);
        switch (args[0]) {
            case "setup" -> setup(dir);
            case "sign" -> sign(dir, args);
            case "extend" -> extend(dir, args);
            case "verify" -> verify(dir, args);
            case "issue" -> issue(dir, args);
            default -> throw new IllegalArgumentException(args[0]);
        }
    }

    private static Date at(long time) {
        return Date.from(Instant.ofEpochSecond(time));
    }

    private static X509Certificate certificate(
            BigInteger serial, X500Name subject, KeyPair key,
            X509Certificate issuer, KeyPair issuerKey, boolean ca, boolean tsa) throws Exception {
        var issuerName = issuer == null
                ? subject : X500Name.getInstance(issuer.getSubjectX500Principal().getEncoded());
        var builder = new JcaX509v3CertificateBuilder(issuerName, serial,
                at(1_700_000_000L), at(2_050_000_000L), subject, key.getPublic());
        var extensions = new JcaX509ExtensionUtils();
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        builder.addExtension(Extension.keyUsage, true,
                new KeyUsage(ca ? KeyUsage.keyCertSign | KeyUsage.cRLSign : KeyUsage.digitalSignature));
        builder.addExtension(Extension.subjectKeyIdentifier, false,
                extensions.createSubjectKeyIdentifier(key.getPublic()));
        builder.addExtension(Extension.authorityKeyIdentifier, false,
                extensions.createAuthorityKeyIdentifier(issuerKey.getPublic()));
        if (tsa) {
            builder.addExtension(Extension.extendedKeyUsage, true,
                    new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        }
        return new JcaX509CertificateConverter().getCertificate(builder.build(
                new JcaContentSignerBuilder("SHA256withRSA").build(issuerKey.getPrivate())));
    }

    private static void setup(Path dir) throws Exception {
        Files.createDirectories(dir);
        var rng = SecureRandom.getInstance("SHA1PRNG");
        rng.setSeed("structured-jades qualification fixtures".getBytes(StandardCharsets.US_ASCII));
        var gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048, rng);
        var rootKey = gen.generateKeyPair();
        var leafKey = gen.generateKeyPair();
        var tsaKey = gen.generateKeyPair();
        var root = certificate(BigInteger.ONE, new X500Name("CN=JAdES fixture root"),
                rootKey, null, rootKey, true, false);
        var leaf = certificate(BigInteger.TWO, new X500Name("CN=JAdES fixture signer"),
                leafKey, root, rootKey, false, false);
        var tsa = certificate(BigInteger.valueOf(3), new X500Name("CN=JAdES fixture TSA"),
                tsaKey, root, rootKey, false, true);
        Files.write(dir.resolve("root.der"), root.getEncoded());
        Files.write(dir.resolve("leaf.der"), leaf.getEncoded());
        Files.write(dir.resolve("leaf.key"), leafKey.getPrivate().getEncoded());
        Files.writeString(dir.resolve("root.pem"), "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(root.getEncoded())
                + "\n-----END CERTIFICATE-----\n");
        var builder = new JcaX509v2CRLBuilder(root.getSubjectX500Principal(), at(SIGNING - 3_600));
        builder.setNextUpdate(at(SIGNING + 86_400));
        builder.addExtension(Extension.authorityKeyIdentifier, false,
                new JcaX509ExtensionUtils().createAuthorityKeyIdentifier(rootKey.getPublic()));
        var crl = new JcaX509CRLConverter().getCRL(builder.build(
                new JcaContentSignerBuilder("SHA256withRSA").build(rootKey.getPrivate())));
        Files.write(dir.resolve("root.crl"), crl.getEncoded());
        var store = KeyStore.getInstance("PKCS12");
        store.load(null, PASSWORD);
        // The root is supplied by the verifier. Carry only the TSA leaf in
        // the token to avoid the oracle's unordered implicit CMS certificate set.
        store.setKeyEntry("tsa", tsaKey.getPrivate(), PASSWORD, new Certificate[] {tsa});
        try (OutputStream output = Files.newOutputStream(dir.resolve("tsa.p12"))) {
            store.store(output, PASSWORD);
        }
    }

    private static CommonCertificateVerifier verifier(Path dir, boolean trust, boolean acquire)
            throws Exception {
        var verifier = new CommonCertificateVerifier();
        verifier.setAIASource(null);
        if (trust) {
            var anchors = new CommonTrustedCertificateSource();
            anchors.addCertificate(DSSUtils.loadCertificate(Files.readAllBytes(dir.resolve("root.der"))));
            verifier.setTrustedCertSources(anchors);
        }
        if (acquire) {
            verifier.setCrlSource(new ExternalResourcesCRLSource(named(dir.resolve("root.crl"))));
        }
        return verifier;
    }

    private static KeyEntityTSPSource tsa(Path dir, long time) throws Exception {
        var source = new KeyEntityTSPSource(dir.resolve("tsa.p12").toFile(), "PKCS12",
                PASSWORD, "tsa", PASSWORD);
        source.setTsaPolicy("1.3.6.1.4.1.13762.3");
        source.setProductionTime(at(time));
        return source;
    }

    private static void issue(Path dir, String[] args) throws Exception {
        var input = Files.readAllBytes(Path.of(args[2]));
        var stamp = tsa(dir, Long.parseLong(args[4])).getTimeStampResponse(
                DigestAlgorithm.SHA256, java.security.MessageDigest.getInstance("SHA-256").digest(input));
        var token = new org.bouncycastle.cms.CMSSignedData(stamp.getBytes());
        Files.write(Path.of(args[3]), token.getEncoded("DER"));
    }

    private static void sign(Path dir, String[] args) throws Exception {
        var service = new JAdESService(verifier(dir, true, false));
        var parameters = new JAdESSignatureParameters();
        parameters.setSignatureLevel(SignatureLevel.JAdES_BASELINE_B);
        var leaf = DSSUtils.loadCertificate(Files.readAllBytes(dir.resolve("leaf.der")));
        var root = DSSUtils.loadCertificate(Files.readAllBytes(dir.resolve("root.der")));
        parameters.setSigningCertificate(leaf);
        parameters.setCertificateChain(List.of(leaf, root));
        parameters.setIncludeCertificateChain(true);
        parameters.setSigningCertificateDigestMethod(DigestAlgorithm.SHA256);
        parameters.setDigestAlgorithm(DigestAlgorithm.SHA256);
        parameters.setEncryptionAlgorithm(EncryptionAlgorithm.RSA);
        parameters.bLevel().setSigningDate(at(SIGNING));
        parameters.setJwsSerializationType(JWSSerializationType.valueOf(args[4]));
        parameters.setSignaturePackaging(SignaturePackaging.valueOf(args[5]));
        parameters.setSigDMechanism(SigDMechanism.valueOf(args[6]));
        parameters.setBase64UrlEncodedPayload(Boolean.parseBoolean(args[7]));
        var data = named(Path.of(args[2]));
        var key = KeyFactory.getInstance("RSA").generatePrivate(
                new PKCS8EncodedKeySpec(Files.readAllBytes(dir.resolve("leaf.key"))));
        var rsa = Signature.getInstance("SHA256withRSA");
        rsa.initSign(key);
        rsa.update(service.getDataToSign(data, parameters).getBytes());
        var signed = new SignatureValue(SignatureAlgorithm.RSA_SHA256, rsa.sign());
        service.signDocument(data, parameters, signed).save(args[3]);
    }

    private static void extend(Path dir, String[] args) throws Exception {
        var service = new JAdESService(verifier(dir, true, true));
        service.setTspSource(tsa(dir, Long.parseLong(args[5])));
        var parameters = new JAdESSignatureParameters();
        var target = args[4].equals("LT-default") ? "LT" : args[4];
        parameters.setSignatureLevel(SignatureLevel.valueOf("JAdES_BASELINE_" + target));
        if (!args[4].equals("LT-default")) {
            parameters.setValidationDataEncapsulationStrategy(
                    ValidationDataEncapsulationStrategy.ANY_VALIDATION_DATA_ONLY);
        }
        parameters.setJwsSerializationType(JWSSerializationType.FLATTENED_JSON_SERIALIZATION);
        parameters.setBase64UrlEncodedEtsiUComponents(true);
        if (args.length > 6) {
            parameters.setDetachedContents(List.of(named(Path.of(args[6]))));
        }
        service.extendDocument(named(Path.of(args[2])), parameters).save(args[3]);
    }

    private static DSSDocument named(Path path) {
        var document = new FileDocument(path.toFile());
        document.setName(path.getFileName().toString());
        return document;
    }

    private static void verify(Path dir, String[] args) throws Exception {
        var validator = SignedDocumentValidator.fromDocument(named(Path.of(args[2])));
        validator.setCertificateVerifier(verifier(dir, Boolean.parseBoolean(args[3]), false));
        validator.setValidationTime(at(SIGNING + 21_600));
        if (args.length > 4) {
            validator.setDetachedContents(List.of(named(Path.of(args[4]))));
        }
        var reports = validator.validateDocument();
        var summary = reports.getSimpleReport();
        var diagnostic = reports.getDiagnosticData();
        for (String id : summary.getSignatureIdList()) {
            var item = diagnostic.getSignatureById(id);
            System.out.printf("%s\t%s\t%s\t%s\t%s%n",
                    summary.getSignatureFormat(id), item.isSignatureIntact(), item.isSignatureValid(),
                    summary.getIndication(id), summary.getSubIndication(id));
        }
    }
}
